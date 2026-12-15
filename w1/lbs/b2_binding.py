"""Explicit B2 binding and append-only reconciliation; no credential defaults.

Credentials are read by their owner only and are never part of configuration
records or errors. Native B2 creates versions, so one serialized writer is
required. Pre/post version checks detect races; they are not atomic object lock.
No delete/update API exists here, and uncertain uploads are never retried.
"""
import base64
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import stat
import threading
import urllib.error
import urllib.parse
import urllib.request


class BindingError(ValueError):
    """Public, sanitized configuration/provider/conflict failure."""


@dataclass(frozen=True)
class B2Config:
    provider: str
    bucket: str
    credentials_path: str

    def record(self):
        return dict(provider=self.provider, bucket=self.bucket,
                    credentials_path=self.credentials_path, version='lbs-b2-binding/v1')

    def credentials(self):
        try:
            if self.provider != 'B2' or self.bucket != 'defiaudit-lbs-anchors' or not Path(self.credentials_path).is_absolute():
                raise ValueError()
            fd = os.open(self.credentials_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb') as stream:
                info = os.fstat(stream.fileno())
                if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                        or info.st_uid != os.geteuid()):
                    raise ValueError()
                raw = stream.read(16385)
                if len(raw) > 16384:
                    raise ValueError()
                fields = json.loads(raw)
                if not all(type(fields.get(k)) is str and fields[k] for k in ('keyID', 'applicationKey')):
                    raise ValueError()
                return {k: fields[k] for k in ('keyID', 'applicationKey')}
        except Exception:
            raise BindingError('B2 configuration/owner-only credentials invalid [REDACTED]') from None


class B2Native:
    """Bounded native API, complete version listings, exact authenticated reads."""
    def __init__(self, config):
        self.config = config
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        credentials = config.credentials()
        basic = base64.b64encode((credentials['keyID'] + ':' + credentials['applicationKey']).encode()).decode()
        try:
            auth = self._request('GET', 'https://api.backblazeb2.com/b2api/v3/b2_authorize_account',
                                 headers={'Authorization': 'Basic ' + basic})
            storage = auth.get('apiInfo', {}).get('storageApi', auth)
            self._token = auth['authorizationToken']
            self._api = self._safe_url(storage['apiUrl'])
            self._download = self._safe_url(storage['downloadUrl'])
            allowed = storage.get('allowed', auth.get('allowed', {}))
            bucket_id = allowed.get('bucketId')
            if allowed.get('bucketName') == config.bucket and bucket_id:
                self._bucket = bucket_id
            else:
                buckets = self._call('b2_list_buckets', dict(accountId=auth['accountId'], bucketName=config.bucket))['buckets']
                matches = [b for b in buckets if b['bucketName'] == config.bucket]
                if len(matches) != 1:
                    raise BindingError('B2 bucket selection failed [REDACTED]')
                self._bucket = matches[0]['bucketId']
            self.writes = 0
            self.written = []
        except BindingError:
            raise
        except Exception:
            raise BindingError('B2 authorization/configuration failed [REDACTED]') from None
        finally:
            del credentials, basic

    @staticmethod
    def _safe_url(url):
        parsed = urllib.parse.urlsplit(url)
        if (parsed.scheme != 'https' or parsed.username or parsed.password or parsed.query or parsed.fragment
                or not parsed.hostname or not parsed.hostname.endswith(('.backblazeb2.com', '.backblaze.com'))):
            raise BindingError('B2 endpoint refused [REDACTED]')
        return url.rstrip('/')

    def _request(self, method, url, data=None, headers=None, raw=False):
        try:
            request = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
            with self._opener.open(request, timeout=25) as response:
                body = response.read(16777217)
                if len(body) > 16777216:
                    raise BindingError('B2 response exceeds bound [REDACTED]')
                return body if raw else json.loads(body)
        except urllib.error.HTTPError as error:
            # Do not read or include provider body, headers, URLs, or key IDs.
            raise BindingError('B2 API HTTP ' + str(error.code) + ' [REDACTED]') from None
        except BindingError:
            raise
        except Exception:
            raise BindingError('B2 API transport/response failure [REDACTED]') from None

    def _call(self, operation, arguments):
        return self._request('POST', self._api + '/b2api/v3/' + operation,
                             json.dumps(arguments).encode(),
                             {'Authorization': self._token, 'Content-Type': 'application/json'})

    def versions(self, prefix):
        rows = []
        arguments = dict(bucketId=self._bucket, prefix=prefix, maxFileCount=1000)
        pages = 0
        while True:
            pages += 1
            if pages > 100:
                raise BindingError('B2 listing bound exceeded [REDACTED]')
            value = self._call('b2_list_file_versions', arguments)
            for item in value['files']:
                rows.append(dict(name=item['fileName'], digest=None, metadata=item.get('fileInfo', {}),
                                 sha1=item['contentSha1'], size=item['contentLength'],
                                 content_type=item.get('contentType'), version=item['fileId'], action=item['action']))
            if value['nextFileName'] is None:
                return rows
            if not value['nextFileName'] or not value['nextFileId']:
                raise BindingError('invalid B2 continuation [REDACTED]')
            arguments.update(startFileName=value['nextFileName'], startFileId=value['nextFileId'])

    def read(self, version):
        query = urllib.parse.urlencode(dict(fileId=version))
        return self._request('GET', self._download + '/b2api/v3/b2_download_file_by_id?' + query,
                             headers={'Authorization': self._token}, raw=True)

    def upload(self, key, raw, metadata):
        upload = self._call('b2_get_upload_url', dict(bucketId=self._bucket))
        url = self._safe_url(upload['uploadUrl'])
        self._request('POST', url, raw, {'Authorization': upload['authorizationToken'],
                      'X-Bz-File-Name': urllib.parse.quote(key, safe='/'),
                      'Content-Type': 'application/json', 'X-Bz-Content-Sha1': hashlib.sha1(raw).hexdigest(),
                      'X-Bz-Info-sha256': metadata['sha256']})
        self.writes += 1
        self.written.append(dict(name=key, sha256=metadata['sha256']))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise BindingError('B2 redirect refused [REDACTED]')


class B2Store:
    def __init__(self, api):
        self.api = api
        self._lock = threading.RLock()

    def _versions(self, prefix):
        try:
            return self.api.versions(prefix)
        except BindingError:
            raise
        except Exception:
            raise BindingError('B2 version listing failed [REDACTED]') from None

    def read_version(self, version):
        try:
            return self.api.read(version)
        except BindingError:
            raise
        except Exception:
            raise BindingError('B2 exact read failed [REDACTED]') from None

    def classify(self, key, raw):
        digest = hashlib.sha256(raw).hexdigest()
        if not key.endswith('/' + digest):
            return 'conflict'
        rows = [r for r in self._versions(key) if r['name'] == key]
        if not rows:
            return 'missing'
        if len(rows) != 1:
            return 'conflict'
        row = rows[0]
        if (row['action'] != 'upload' or row['content_type'] != 'application/json'
                or row['metadata'] != {'sha256': digest}):
            return 'conflict'
        actual = self.read_version(row['version'])
        return 'identical' if actual == raw and hashlib.sha256(actual).hexdigest() == digest else 'conflict'

    def inventory(self, prefix, objects):
        """Return immutable file IDs in publication order, allowing only a missing tail."""
        rows = self._versions(prefix)
        by_name = {row['name']: row for row in rows}
        versions = []
        for key, raw in objects[:len(rows)]:
            row = by_name.pop(key, None)
            digest = hashlib.sha256(raw).hexdigest()
            if (not row or row['action'] != 'upload' or not key.endswith('/' + digest)
                    or row['content_type'] != 'application/json' or row['metadata'] != {'sha256': digest}
                    or row['size'] != len(raw) or row['sha1'] != hashlib.sha1(raw).hexdigest()
                    or type(row['version']) is not str or not row['version']):
                raise BindingError('B2 history gap or conflict [REDACTED]')
            versions.append(row['version'])
        if by_name or len(set(versions)) != len(rows):
            raise BindingError('unexpected or duplicate B2 version [REDACTED]')
        return versions

    def put(self, key, raw):
        self.put_verified(key, raw)
        return True

    def put_verified(self, key, raw):
        with self._lock:
            status = self.classify(key, raw)
            if status == 'identical':
                return None
            if status != 'missing':
                raise BindingError('B2 existing object conflict; zero writes [REDACTED]')
            # Repeat immediately before upload; never call upload for a known name.
            if self.classify(key, raw) != 'missing':
                raise BindingError('B2 object appeared before upload; zero writes [REDACTED]')
            try:
                self.api.upload(key, raw, {'sha256': hashlib.sha256(raw).hexdigest()})
            except BindingError:
                raise
            except Exception:
                raise BindingError('B2 upload outcome uncertain; no retry [REDACTED]') from None
            versions = self.inventory(key, [(key, raw)])
            if not versions or self.read_version(versions[0]) != raw:
                raise BindingError('B2 post-upload version/content conflict [REDACTED]')
            return versions[0]

    def get(self, key):
        rows = [r for r in self._versions(key) if r['name'] == key]
        if not rows:
            return None
        if len(rows) != 1 or rows[0]['action'] != 'upload':
            raise BindingError('B2 retained version/delete-marker conflict [REDACTED]')
        return self.read_version(rows[0]['version'])

    def list_prefix(self, prefix):
        result = []
        for row in self._versions(prefix):
            raw = self.read_version(row['version']) if row['action'] == 'upload' else None
            result.append((row['name'], hashlib.sha256(raw).hexdigest() if raw is not None else None))
        return result


class ReconcilePlan:
    """Preflight every expected object and unexpected namespace object before writes."""
    def __init__(self, store, objects, prefix=None):
        self.store = store
        self.objects = tuple(objects)
        if len({k for k, _ in self.objects}) != len(self.objects):
            raise BindingError('duplicate local object names [REDACTED]')
        self.entries = [dict(name=key, sha256=hashlib.sha256(raw).hexdigest(), status=store.classify(key, raw))
                        for key, raw in self.objects]
        if prefix is not None:
            expected = {key for key, _ in self.objects}
            for key, digest in store.list_prefix(prefix):
                if key not in expected:
                    self.entries.append(dict(name=key, sha256=digest, status='conflict'))
        self.counts = {status: sum(e['status'] == status for e in self.entries)
                       for status in ('identical', 'missing', 'conflict')}

    def execute(self):
        if self.counts['conflict']:
            raise BindingError('reconcile conflicts; zero writes [REDACTED]')
        # Recheck the complete plan before any write, then preserve supplied
        # sequence-zero / record / head publication order.
        current = [self.store.classify(key, raw) for key, raw in self.objects]
        if 'conflict' in current:
            raise BindingError('reconcile changed/conflicting state; zero writes [REDACTED]')
        writes = 0
        for (key, raw), status in zip(self.objects, current):
            if status == 'missing':
                self.store.put(key, raw)
                writes += 1
        return writes
