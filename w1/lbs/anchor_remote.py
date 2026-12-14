"""Injected off-host anchor port with no credentials or trust defaults.

The injected client supplies put(key, bytes) -> literal bool, get(key) ->
bytes | None, and list_prefix(prefix) -> iterable of (key, sha256 | None).
Each entry describes ONE retained version; None denotes a delete marker.
Listings MUST be complete, strongly consistent, and include hidden versions and
markers. Hashes describe exact stored bytes, not caller metadata. A provider
binding must implement and live-test this contract. The separate b2_binding
client also provides classify(key, bytes) for metadata checks on replay.

Uploads need not be conditional: duplicate names create versions and change
latest readback. Every object name includes the SHA-256 of its exact bytes.
Preflight and post-upload listings reject collisions, versions, and deletions.
Heads are published only after record verification. These checks detect races;
they do not provide atomic write-once storage or object lock. Full chain
validation rejects gaps, forks, and orphan records. Instances remember observed
heads; a new instance cannot detect a completely hidden coherent suffix without
an external checkpoint. Signatures/authority and durable incident reconciliation
belong to Stage 3D. This adapter alone proves no independence.
"""
from contextlib import contextmanager
import hashlib
import json
import threading
from typing import Iterable, Protocol

from . import canonical as c


class ObjectStore(Protocol):
    def put(self, key: str, data: bytes) -> bool: ...
    def get(self, key: str) -> bytes | None: ...
    def list_prefix(self, prefix: str) -> Iterable[tuple[str, str | None]]: ...


class RemoteAnchor:
    def __init__(self, client: ObjectStore, *, initial_heads, initialize=False):
        self._client = client
        self._bases = dict(initial_heads)
        self._seen = {}
        self._failed = False
        self._lock = threading.RLock()
        if not self._bases or type(initialize) is not bool:
            raise ValueError('explicit pinned bases required')
        for namespace, head in self._bases.items():
            c.namespace(namespace)
            if type(head) is not c.SealRef or head.issuer_namespace != namespace:
                raise ValueError('explicit namespace/base required')
        with self._operation():
            for namespace, base in self._bases.items():
                if initialize:
                    if self._keys(self._prefix(namespace)):
                        raise ValueError('anchor namespace already provisioned')
                    raw = self._head_bytes(0, base, None)
                    self._put(self._head_key(namespace, 0, raw), raw)
                self._scan(namespace)

    @contextmanager
    def _operation(self):
        with self._lock:
            if self._failed:
                raise ValueError('remote anchor unavailable; owner reconciliation required')
            try:
                yield
            except Exception:
                self._failed = True
                raise ValueError('remote anchor refused or uncertain; owner reconciliation required') from None

    @staticmethod
    def _prefix(namespace):
        return 'lbs-anchor-v1/' + namespace + '/'

    @classmethod
    def _head_key(cls, namespace, sequence, raw):
        return cls._prefix(namespace) + 'heads/' + str(sequence) + '/' + cls._hash(raw)

    @classmethod
    def _record_key(cls, record):
        ref = record.ref
        return (cls._prefix(ref.issuer_namespace) + 'records/' + str(record.core['sequence'])
                + '/' + ref.record_type + '/' + ref.digest + '/' + cls._hash(record.encoded))

    @classmethod
    def publication(cls, base, records):
        """Namespace prefix and ordered objects for an authenticated local replay."""
        ns = base.issuer_namespace
        raw = cls._head_bytes(0, base, None)
        objects = [(cls._head_key(ns, 0, raw), raw)]
        previous = base
        for seq, record in enumerate(records, 1):
            if (record.ref.issuer_namespace != ns or record.core['sequence'] != seq
                    or record.core['previous_head_ref'] != c.primitive(previous)):
                raise ValueError('publication chain mismatch')
            raw = cls._head_bytes(seq, record.ref, previous)
            objects.extend(((cls._record_key(record), record.encoded), (cls._head_key(ns, seq, raw), raw)))
            previous = record.ref
        return cls._prefix(ns), objects

    @staticmethod
    def _head_bytes(sequence, ref, previous):
        return c.canonical_json(dict(sequence=sequence, ref=ref, previous_head_ref=previous))

    @staticmethod
    def _hash(raw):
        return hashlib.sha256(raw).hexdigest()

    def _keys(self, prefix):
        keys = set()
        for entry in self._client.list_prefix(prefix):
            if type(entry) is not tuple or len(entry) != 2:
                raise ValueError('version listing required')
            key, digest = entry
            if (type(key) is not str or not key.startswith(prefix)
                    or type(digest) is not str or len(digest) != 64
                    or any(ch not in '0123456789abcdef' for ch in digest)
                    or key.rsplit('/', 1)[-1] != digest):
                raise ValueError('invalid version hash/name or delete marker')
            if key in keys:
                raise ValueError('multiple retained versions')
            keys.add(key)
        return keys

    def _get(self, key):
        raw = self._client.get(key)
        if type(raw) is not bytes or self._hash(raw) != key.rsplit('/', 1)[-1]:
            raise ValueError('missing/deleted object or content hash mismatch')
        return raw

    def _put(self, key, raw):
        # Never knowingly create another version, even with identical bytes.
        if key in self._keys(key):
            raise ValueError('object name already exists')
        if self._client.put(key, raw) is not True:
            raise ValueError('upload refused or uncertain')
        if self._keys(key) != {key}:
            raise ValueError('write version verification failed')
        if self._get(key) != raw:
            raise ValueError('exact write readback mismatch')

    @staticmethod
    def _record(record):
        if type(record) is not c.SignedRecord or type(record.encoded) is not bytes:
            raise ValueError('exact record bytes required')
        env = record.envelope
        if (set(env) != {'codec', 'core', 'signature', 'seal'} or env['codec'] != c.CODEC
                or c.canonical_json(env) != record.encoded
                or env['seal'] != dict(algorithm='sha256', digest=c.seal_digest(env['core'], env['signature']))):
            raise ValueError('invalid exact record')
        c.uint(record.core['sequence'])
        # The caller authenticates signature, schema, and authority, as in 3D.
        c.decode_value(c.SealRef, record.core['previous_head_ref'])
        record.ref
        return record

    def _scan(self, namespace):
        base = self._bases[namespace]
        prefix = self._prefix(namespace)
        keys = self._keys(prefix)
        head_keys = {}
        for key in keys:
            if key.startswith(prefix + 'heads/'):
                slot, digest = key[len(prefix + 'heads/'):].split('/')
                sequence = int(slot)
                if str(sequence) != slot or sequence in head_keys:
                    raise ValueError('conflicting head sequence')
                head_keys[sequence] = key
        if not head_keys or set(head_keys) != set(range(len(head_keys))):
            raise ValueError('head gap/rollback')
        expected_keys = set(head_keys.values())
        if self._get(head_keys[0]) != self._head_bytes(0, base, None):
            raise ValueError('base pin mismatch')
        previous = base
        chain = {0: base}
        for sequence in range(1, len(head_keys)):
            raw = self._get(head_keys[sequence])
            head = json.loads(raw)
            ref = c.decode_value(c.SealRef, head['ref'])
            if ref.issuer_namespace != namespace or raw != self._head_bytes(sequence, ref, previous):
                raise ValueError('head replay/conflict')
            record_prefix = prefix + 'records/' + str(sequence) + '/' + ref.record_type + '/' + ref.digest + '/'
            matches = [key for key in keys if key.startswith(record_prefix)]
            if len(matches) != 1:
                raise ValueError('missing/conflicting record')
            key = matches[0]
            record = self._record(c.SignedRecord(self._get(key)))
            if (key != self._record_key(record) or record.ref != ref or record.core['sequence'] != sequence
                    or record.core['previous_head_ref'] != c.primitive(previous)):
                raise ValueError('record sequence/head mismatch')
            expected_keys.add(key)
            chain[sequence] = previous = ref
        if keys != expected_keys:
            raise ValueError('orphan record or conflicting sequence')
        seen = self._seen.get(namespace)
        if seen is not None and chain.get(seen[0]) != seen[1]:
            raise ValueError('observed head rollback/replay')
        result = len(head_keys) - 1, previous
        self._seen[namespace] = result
        return result

    def initial_head(self, namespace):
        with self._operation():
            self._scan(namespace)
            return 0, self._bases[namespace]

    def confirm_ledger(self, namespace, head):
        with self._operation():
            return self._scan(namespace)[1] == head

    def current_head(self, namespace):
        with self._operation():
            return self._scan(namespace)

    def confirm(self, record):
        with self._operation():
            record = self._record(record)
            self._scan(record.ref.issuer_namespace)
            key = self._record_key(record)
            return key in self._keys(self._prefix(record.ref.issuer_namespace)) and self._get(key) == record.encoded

    def persist(self, record):
        with self._operation():
            record = self._record(record)
            namespace = record.ref.issuer_namespace
            sequence, head = self._scan(namespace)
            if record.core['sequence'] <= sequence:
                # Reconcile only an exact, already published pair. Never enter
                # the upload path if an object disappears after the scan.
                slot = record.core['sequence']
                raw = self._head_bytes(slot, record.ref, record.core['previous_head_ref'])
                classify = getattr(self._client, 'classify', None)
                for key, expected in ((self._record_key(record), record.encoded),
                                      (self._head_key(namespace, slot, raw), raw)):
                    if self._keys(key) != {key} or self._get(key) != expected:
                        raise ValueError('conflicting historical object')
                    if classify is not None and classify(key, expected) != 'identical':
                        raise ValueError('historical object metadata conflict')
                return True
            if (record.core['sequence'] != sequence + 1
                    or record.core['previous_head_ref'] != c.primitive(head)):
                raise ValueError('duplicate/conflicting sequence')
            self._put(self._record_key(record), record.encoded)
            raw = self._head_bytes(sequence + 1, record.ref, head)
            self._put(self._head_key(namespace, sequence + 1, raw), raw)
            if self._scan(namespace) != (sequence + 1, record.ref):
                raise ValueError('current head mismatch')
            return True
