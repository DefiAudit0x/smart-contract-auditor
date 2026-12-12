"""Simulated off-host anchor port; no network, credentials, or trust defaults.

The injected client supplies put_if_absent(key, bytes) -> literal bool,
get(key) -> bytes | None, and list_prefix(prefix) -> iterable of key strings.
Listings MUST be complete, strongly consistent, and include retained keys
hidden by delete markers; get returns None for missing/deleted objects. A
provider binding must implement and live-test this contract, including version
and delete-marker handling. This module does not supply that binding.

Head objects are immutable sequence slots, published after exact record
readback. Full chain validation rejects gaps, forks, orphan records, and visible
deletions. An instance remembers its highest observed head. A new instance
cannot detect a completely hidden coherent suffix without an external checkpoint.
Signatures/authority and durable incident reconciliation belong to Stage 3D.
Write-once requires provider conditional writes AND object lock: unverified
until the live duplicate-write gate. This adapter alone proves no independence.
"""
from contextlib import contextmanager
import json
import threading
from typing import Iterable, Protocol

from . import canonical as c


class ObjectStore(Protocol):
    def put_if_absent(self, key: str, data: bytes) -> bool: ...
    def get(self, key: str) -> bytes | None: ...
    def list_prefix(self, prefix: str) -> Iterable[str]: ...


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
                    self._put(self._head_key(namespace, 0), self._head_bytes(0, base, None))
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

    def _head_key(self, namespace, sequence):
        return self._prefix(namespace) + 'heads/' + str(sequence)

    def _record_key(self, record):
        ref = record.ref
        return (self._prefix(ref.issuer_namespace) + 'records/' + str(record.core['sequence'])
                + '/' + ref.record_type + '/' + ref.digest)

    @staticmethod
    def _head_bytes(sequence, ref, previous):
        return c.canonical_json(dict(sequence=sequence, ref=ref, previous_head_ref=previous))

    def _keys(self, prefix):
        keys = list(self._client.list_prefix(prefix))
        if any(type(key) is not str or not key.startswith(prefix) for key in keys):
            raise ValueError('invalid complete listing')
        if len(set(keys)) != len(keys):
            raise ValueError('duplicate listing keys')
        return set(keys)

    def _get(self, key):
        raw = self._client.get(key)
        if type(raw) is not bytes:
            raise ValueError('missing/deleted object or non-exact bytes')
        return raw

    def _put(self, key, raw):
        if self._client.put_if_absent(key, raw) is not True:
            raise ValueError('conditional write refused or uncertain')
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
        head_keys = {key for key in keys if key.startswith(prefix + 'heads/')}
        expected_keys = {self._head_key(namespace, i) for i in range(len(head_keys))}
        if not head_keys or head_keys != expected_keys:
            raise ValueError('head gap/rollback')
        if self._get(self._head_key(namespace, 0)) != self._head_bytes(0, base, None):
            raise ValueError('base pin mismatch')
        previous = base
        chain = {0: base}
        for sequence in range(1, len(head_keys)):
            raw = self._get(self._head_key(namespace, sequence))
            head = json.loads(raw)
            ref = c.decode_value(c.SealRef, head['ref'])
            if ref.issuer_namespace != namespace or raw != self._head_bytes(sequence, ref, previous):
                raise ValueError('head replay/conflict')
            key = prefix + 'records/' + str(sequence) + '/' + ref.record_type + '/' + ref.digest
            record = self._record(c.SignedRecord(self._get(key)))
            if (record.ref != ref or record.core['sequence'] != sequence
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
            # Even an exact duplicate is refused; read-only confirm is available.
            if (record.core['sequence'] != sequence + 1
                    or record.core['previous_head_ref'] != c.primitive(head)):
                raise ValueError('duplicate/conflicting sequence')
            self._put(self._record_key(record), record.encoded)
            self._put(self._head_key(namespace, sequence + 1),
                      self._head_bytes(sequence + 1, record.ref, head))
            if self._scan(namespace) != (sequence + 1, record.ref):
                raise ValueError('current head mismatch')
            return True
