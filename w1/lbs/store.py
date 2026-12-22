"""Offline sealed records and append-only file journal with a separate anchor.

All participating writers and deliveries use transaction(). Crash between journal
and anchor commits fails closed; neither file is silently repaired. Anchors must
be protected independently by the host; hashes cannot defeat rollback of BOTH.

G3 store-write hardening: operations are relative to a pinned directory fd
opened O_NOFOLLOW; journal/anchor/lock must be owner-held regular files with
one link and no group/world write; writes use a random O_EXCL|O_NOFOLLOW
0600 temp, fsync, replace, then directory fsync. This does not prove
independent anchor custody, power-loss behaviour beyond that fsync order,
multi-writer safety beyond flock, or close G3/Q6 (still FAIL).
"""
from contextlib import contextmanager
from dataclasses import fields
import fcntl
import json
import os
from pathlib import Path
import threading
from . import evidence as e
from . import consent as c
from .qualification import QualificationRecord, namespaced
from .revocation import RevocationEvent

_CLASSES = {cls.__name__: cls for cls in (
    QualificationRecord, RevocationEvent, c.ConsentEvent, e.Attempt, e.Binding,
    e.Stage, e.Run, e.Snapshot, e.Submission, e.ObserverAuthority, e.Deployment,
    e.Connection, e.RoundTripProof, e.Result, e.HistoryEvent)}
_ROOTS = (QualificationRecord, RevocationEvent, c.ConsentEvent, e.Attempt)
_LOCKS = {}
_LOCKS_GUARD = threading.Lock()


def _dump(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def _encode(obj):
    if type(obj) in _CLASSES.values():
        obj.verify_integrity()
        return {'type': type(obj).__name__, 'fields': {
            f.name: _encode(getattr(obj, f.name)) for f in fields(obj)}}
    if type(obj) is bytes:
        return {'bytes': obj.hex()}
    if type(obj) is tuple:
        return [_encode(v) for v in obj]
    if obj is None or type(obj) in (str, int, bool):
        return obj
    raise ValueError('unsupported codec value')


def _decode(obj):
    if type(obj) is list:
        return tuple(_decode(v) for v in obj)
    if type(obj) is dict:
        if set(obj) == {'bytes'}:
            return bytes.fromhex(obj['bytes'])
        if set(obj) != {'type', 'fields'} or obj['type'] not in _CLASSES:
            raise ValueError('unknown codec type')
        cls = _CLASSES[obj['type']]
        values = obj['fields']
        if type(values) is not dict or set(values) != {f.name for f in fields(cls)}:
            raise ValueError('unknown or truncated record fields')
        result = cls(**{k: _decode(v) for k, v in values.items() if k != 'integrity_digest'})
        if result.integrity_digest != values['integrity_digest']:
            raise ValueError('mutated record seal')
        return result
    if obj is None or type(obj) in (str, int, bool):
        return obj
    raise ValueError('unsupported codec value')


def encode_record(record, *, identity):
    namespaced(identity)
    if type(record) not in _ROOTS:
        raise ValueError('unsupported stored record')
    body = dict(codec='lbs-store-v1', identity=identity, record=_encode(record))
    return _dump(dict(body, seal=e.digest(_dump(body))))


def decode_record(payload, *, identity):
    namespaced(identity)
    obj = e.decode_json(payload)
    if type(obj) is not dict or set(obj) != {'codec', 'identity', 'record', 'seal'}:
        raise ValueError('unknown or truncated storage envelope')
    seal = obj.pop('seal')
    if obj['codec'] != 'lbs-store-v1' or obj['identity'] != identity or e.digest(_dump(obj)) != seal:
        raise ValueError('storage namespace/seal mismatch')
    result = _decode(obj['record'])
    if type(result) not in _ROOTS or encode_record(result, identity=identity) != payload:
        raise ValueError('noncanonical or unsupported stored record')
    return result


class FileStore:
    def __init__(self, directory, *, store_id):
        namespaced(store_id)
        # Do not resolve(): a final-component symlink must fail closed in
        # _open_directory instead of silently redirecting the store.
        self.directory = Path(directory).absolute()
        self.store_id = store_id
        with _LOCKS_GUARD:
            self._lock = _LOCKS.setdefault(str(self.directory), threading.RLock())

    @property
    def genesis(self):
        return e.digest(_dump({'store_id': self.store_id, 'codec': 'lbs-store-v1'}))

    @staticmethod
    def _validate(info, *, directory=False):
        if directory:
            if not (info.st_mode & 0o170000) == 0o040000:
                raise ValueError('store path is not a directory')
        elif not (info.st_mode & 0o170000) == 0o100000 or info.st_nlink != 1:
            raise ValueError('store entry is not a single-link regular file')
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise ValueError('store entry owner/permissions are unsafe')

    def _open_directory(self):
        fd = os.open(self.directory,
                     os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            self._validate(os.fstat(fd), directory=True)
        except BaseException:
            os.close(fd)
            raise
        return fd

    def _read(self, name, dir_fd):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                     dir_fd=dir_fd)
        try:
            self._validate(os.fstat(fd))
            chunks = []
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    return b''.join(chunks)
                chunks.append(chunk)
        finally:
            os.close(fd)

    def _write(self, name, data, dir_fd):
        try:
            self._validate(os.stat(name, dir_fd=dir_fd, follow_symlinks=False))
        except FileNotFoundError:
            pass
        temp = fd = None
        identity = None
        replaced = False
        try:
            for _ in range(16):
                temp = '.%s.%s.pending' % (name, os.urandom(16).hex())
                try:
                    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                                 dir_fd=dir_fd)
                    break
                except FileExistsError:
                    continue
            else:
                raise ValueError('could not allocate store temp file')
            info = os.fstat(fd)
            self._validate(info)
            identity = (info.st_dev, info.st_ino)
            offset = 0
            while offset < len(data):
                written = os.write(fd, data[offset:])
                if written <= 0:
                    raise OSError('incomplete store write')
                offset += written
            os.fsync(fd)
            os.close(fd)
            fd = None
            os.replace(temp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            replaced = True
            os.fsync(dir_fd)
        except BaseException:
            if fd is not None:
                os.close(fd)
            if temp is not None and not replaced and identity is not None:
                try:
                    info = os.stat(temp, dir_fd=dir_fd, follow_symlinks=False)
                    if (info.st_dev, info.st_ino) == identity:
                        os.unlink(temp, dir_fd=dir_fd)
                except FileNotFoundError:
                    pass
            raise

    def initialize(self):
        """Explicit empty-store creation only; missing anchors are never recreated."""
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self.transaction() as tx:
            for name in ('journal.json', 'anchor.json'):
                try:
                    os.stat(name, dir_fd=tx.dir_fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                raise ValueError('store already exists or is incomplete')
            tx._commit([], self.genesis)

    @contextmanager
    def transaction(self):
        with self._lock:
            dir_fd = self._open_directory()
            try:
                lock_fd = os.open('lock', os.O_RDWR | os.O_CREAT |
                                  os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                                  dir_fd=dir_fd)
                try:
                    self._validate(os.fstat(lock_fd))
                    fcntl.flock(lock_fd, fcntl.LOCK_EX)
                    try:
                        yield _Transaction(self, dir_fd)
                    finally:
                        fcntl.flock(lock_fd, fcntl.LOCK_UN)
                finally:
                    os.close(lock_fd)
            finally:
                os.close(dir_fd)

    def load(self):
        with self.transaction() as tx:
            return tx.load()

    def append(self, record, *, identity, expected_head):
        with self.transaction() as tx:
            return tx.append(record, identity=identity, expected_head=expected_head)


class _Transaction:
    def __init__(self, store, dir_fd):
        self.store = store
        self.dir_fd = dir_fd

    def load(self):
        s = self.store
        journal = e.decode_json(s._read('journal.json', self.dir_fd))
        anchor = e.decode_json(s._read('anchor.json', self.dir_fd))
        if (type(journal) is not dict or set(journal) != {'store_id', 'entries'} or
                journal['store_id'] != s.store_id or type(journal['entries']) is not list or
                type(anchor) is not dict or set(anchor) != {'store_id', 'head'} or
                anchor['store_id'] != s.store_id):
            raise ValueError('foreign or truncated journal/anchor')
        previous, records, identities = s.genesis, [], set()
        for i, entry in enumerate(journal['entries']):
            if type(entry) is not dict or set(entry) != {'sequence', 'previous_ref', 'payload', 'head'}:
                raise ValueError('unknown journal entry')
            body = {k: v for k, v in entry.items() if k != 'head'}
            if (type(entry['sequence']) is not int or entry['sequence'] != i or
                    entry['previous_ref'] != previous or e.digest(_dump(body)) != entry['head']):
                raise ValueError('journal chain mismatch')
            payload = entry['payload'].encode('ascii')
            identity = e.decode_json(payload)['identity']
            if identity in identities:
                raise ValueError('duplicate stored identity')
            identities.add(identity)
            records.append((identity, decode_record(payload, identity=identity)))
            previous = entry['head']
        if previous != anchor['head']:
            raise ValueError('independent head anchor mismatch')
        return tuple(records), previous

    def _commit(self, entries, head):
        s = self.store
        s._write('journal.json', _dump(dict(store_id=s.store_id, entries=entries)), self.dir_fd)
        s._write('anchor.json', _dump(dict(store_id=s.store_id, head=head)), self.dir_fd)

    def append(self, record, *, identity, expected_head):
        records, head = self.load()
        if head != expected_head or identity in {key for key, _ in records}:
            raise ValueError('stale head or duplicate identity')
        if type(record) is QualificationRecord and any(
                type(old) is QualificationRecord and (old.qualification_id == record.qualification_id or
                    old.qualification_ref == record.qualification_ref) for _, old in records):
            raise ValueError('qualification identity already preserved')
        payload = encode_record(record, identity=identity).decode('ascii')
        entries = e.decode_json(self.store._read('journal.json', self.dir_fd))['entries']
        body = dict(sequence=len(entries), previous_ref=head, payload=payload)
        new_head = e.digest(_dump(body))
        self._commit([*entries, dict(body, head=new_head)], new_head)
        return new_head
