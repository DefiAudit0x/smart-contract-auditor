"""Synchronous second anchor. Caller holds the EventLog store lock throughout."""
import hashlib
import logging

from . import b2_binding as b2
from . import canonical as c
from .anchor_remote import RemoteAnchor


class AnchorUnavailable(RuntimeError):
    """Do not turn an infrastructure failure into a signed gate refusal."""


class ServiceAnchor:
    def __init__(self, credentials_path):
        self.config = b2.B2Config('B2', 'defiaudit-lbs-anchors', credentials_path)
        self.failed = False

    def check(self):
        if self.failed:
            raise AnchorUnavailable('B2 anchor unavailable, restart reconciliation required')

    def _fail(self):
        self.failed = True
        logging.getLogger(__name__).error('B2 anchor failed, writer blocked pending startup reconciliation')
        raise AnchorUnavailable('B2 anchor failed [REDACTED]') from None

    def _checkpoint(self, count, versions):
        # Each content-addressed key binds exact local bytes. File IDs bind the
        # immutable versions actually downloaded, independent of listing order.
        pairs = [(key, version) for (key, _), version in zip(self.objects, versions[:count])]
        return hashlib.sha256(c.canonical_json([self.config.bucket, pairs])).hexdigest()

    def _load(self, versions):
        if self.cache is None:
            return 0
        db = self.cache.db
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='b2_verified'").fetchone():
            return 0
        # One instance owns one namespace. An empty or foreign checkpoint is
        # corruption, never a reason to retry from sequence zero.
        (namespace, sequence, digest), = db.execute('SELECT ns,sequence,digest FROM b2_verified')
        c.uint(sequence)
        count = 2 * sequence + 1
        if namespace != self.ns or count > len(versions) or digest != self._checkpoint(count, versions):
            raise ValueError('B2 checkpoint mismatch')
        return count

    def _verify(self, start=None):
        versions = self.store.inventory(self.prefix, self.objects)
        if start is None:
            start = self._load(versions)
        elif versions != self.versions:
            raise ValueError('B2 history changed before append')
        for index in range(start, len(versions)):
            if self.store.read_version(versions[index]) != self.objects[index][1]:
                raise ValueError('B2 content mismatch')
        writes = len(self.objects) - len(versions)
        for key, raw in self.objects[len(versions):]:
            version = self.store.put_verified(key, raw)
            if version is None:
                raise ValueError('B2 object appeared during reconciliation')
            versions.append(version)
        if start < len(versions):
            if self.store.inventory(self.prefix, self.objects) != versions:
                raise ValueError('B2 history changed during verification')
            if self.cache is not None:
                with self.cache.transaction():
                    self.cache.db.execute('CREATE TABLE IF NOT EXISTS b2_verified('
                                          'ns TEXT PRIMARY KEY, sequence INTEGER, digest TEXT)')
                    self.cache.db.execute('INSERT OR REPLACE INTO b2_verified VALUES(?,?,?)',
                                          (self.ns, self.sequence, self._checkpoint(len(versions), versions)))
        self.versions = versions
        return writes

    def reconcile(self, base, head, history, *, cache=None):
        self.check()
        try:
            self.cache = cache
            self.ns = base.issuer_namespace
            c.namespace(self.ns)
            if type(base) is not c.SealRef or head != (history[-1][0].ref if history else base):
                raise ValueError('local head mismatch')
            self.prefix, self.objects = RemoteAnchor.publication(base, (RemoteAnchor._record(r) for r, _ in history))
            self.sequence, self.head = len(history), head
            self.store = b2.B2Store(b2.B2Native(self.config))
            writes = self._verify()
            logging.getLogger(__name__).info('B2 anchor reconciled, %d objects written', writes)
        except Exception:
            self._fail()

    def persist(self, record):
        self.check()
        try:
            # Reopen the protected file and authorize for each write. No stale
            # token or cached credentials after rotation or permission changes.
            self.store.api = b2.B2Native(self.config)
            RemoteAnchor._record(record)
            if (record.ref.issuer_namespace != self.ns or record.core['sequence'] != self.sequence + 1
                    or record.core['previous_head_ref'] != c.primitive(self.head)):
                raise ValueError('B2 append chain mismatch')
            self.sequence += 1
            raw = RemoteAnchor._head_bytes(self.sequence, record.ref, self.head)
            self.objects.extend(((RemoteAnchor._record_key(record), record.encoded),
                                 (RemoteAnchor._head_key(self.ns, self.sequence, raw), raw)))
            self._verify(len(self.versions))
            self.head = record.ref
        except Exception:
            self._fail()
