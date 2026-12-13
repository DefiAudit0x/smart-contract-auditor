"""Local process/SQLite anchor; same host/user is NOT independent storage.

Explicit provisioning is separate from reopening. Signatures and authority
remain the Stage 3D caller's responsibility. Only the worker opens SQLite.
"""
import json
import os
from pathlib import Path
import select
import sqlite3
import stat
import subprocess
import sys
import threading
import time
from . import canonical as c


class AnchorProcess:
    def __init__(self, directory, *, initial_heads, initialize=False, timeout=10):
        self.directory = Path(directory).resolve()
        self._lock = threading.Lock()
        self._buffer = b''
        self.timeout = timeout
        self._failed = False
        bases = {}
        for namespace, head in initial_heads.items():
            c.namespace(namespace)
            if type(head) is not c.SealRef or head.issuer_namespace != namespace:
                raise ValueError('explicit namespace/base required')
            bases[namespace] = c.primitive(head)
        if not bases or timeout <= 0:
            raise ValueError('explicit bases and positive timeout required')
        self.process = subprocess.Popen([sys.executable, '-m', 'w1.lbs.anchor_process'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
        try:
            self._request('open', directory=str(self.directory), bases=bases, initialize=initialize)
        except BaseException:
            self.close()
            raise

    def _request(self, operation, **arguments):
        with self._lock:
            try:
                if self._failed or self.process.poll() is not None:
                    raise ValueError('unavailable')
                raw = c.canonical_json(dict(operation=operation, **arguments)) + b'\n'
                deadline = time.monotonic() + self.timeout
                offset = 0
                while offset < len(raw):
                    _, writable, _ = select.select([], [self.process.stdin], [], max(0, deadline-time.monotonic()))
                    if not writable:
                        raise ValueError('timeout')
                    offset += os.write(self.process.stdin.fileno(), raw[offset:offset+4096])
                while b'\n' not in self._buffer:
                    readable, _, _ = select.select([self.process.stdout], [], [], max(0, deadline-time.monotonic()))
                    if not readable:
                        raise ValueError('timeout')
                    chunk = os.read(self.process.stdout.fileno(), 65536)
                    if not chunk:
                        raise ValueError('closed')
                    self._buffer += chunk
                line, self._buffer = self._buffer.split(b'\n', 1)
                reply = json.loads(line)
                if set(reply) != {'result'}:
                    raise ValueError('worker refused')
                return reply['result']
            except Exception:
                self._failed = True
                raise ValueError('anchor process unavailable or refused request') from None

    def persist(self, record):
        return self._request('persist', encoded=record.encoded.hex())

    def confirm(self, record):
        return self._request('confirm', encoded=record.encoded.hex())

    def confirm_ledger(self, namespace, head):
        return self._request('confirm_ledger', namespace=namespace, head=c.primitive(head))

    def initial_head(self, namespace):
        return 0, c.decode_value(c.SealRef, self._request('initial_head', namespace=namespace))

    def current_head(self, namespace):
        sequence, head = self._request('current_head', namespace=namespace)
        return sequence, c.decode_value(c.SealRef, head)

    def close(self):
        self._failed = True
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        self.process.stdin.close()
        self.process.stdout.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def _open(directory, bases, initialize):
    directory = Path(directory)
    if initialize:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.stat()
    if (not directory.is_dir() or stat.S_IMODE(info.st_mode) != 0o700
            or info.st_uid != os.geteuid()):
        raise ValueError('protected anchor directory required')
    path = directory / 'anchor.sqlite'
    if initialize:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
    info = path.stat()
    if (path.is_symlink() or not path.is_file() or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_uid != os.geteuid()):
        raise ValueError('protected existing anchor store required')
    db = sqlite3.connect(path.as_uri() + '?mode=rw', uri=True, isolation_level=None)
    try:
        db.execute('PRAGMA synchronous=FULL')
        if initialize:
            db.executescript('''
                CREATE TABLE bases(ns TEXT PRIMARY KEY, ref BLOB NOT NULL);
                CREATE TABLE heads(ns TEXT PRIMARY KEY, sequence INTEGER NOT NULL, ref BLOB NOT NULL);
                CREATE TABLE records(ref BLOB PRIMARY KEY, encoded BLOB NOT NULL);
            ''')
            db.execute('BEGIN IMMEDIATE')
            for ns, ref in bases.items():
                head = c.decode_value(c.SealRef, ref)
                if head.issuer_namespace != ns:
                    raise ValueError('foreign base')
                raw = c.canonical_json(head)
                db.execute('INSERT INTO bases VALUES(?,?)', (ns, raw))
                db.execute('INSERT INTO heads VALUES(?,0,?)', (ns, raw))
            db.execute('COMMIT')
        actual = {ns: json.loads(raw) for ns, raw in db.execute('SELECT ns,ref FROM bases')}
        if actual != bases:
            raise ValueError('base pin mismatch')
        return db
    except BaseException:
        db.close()
        raise


def _record(encoded):
    record = c.SignedRecord(bytes.fromhex(encoded))
    env = record.envelope
    if (set(env) != {'codec', 'core', 'signature', 'seal'} or env['codec'] != c.CODEC
            or c.canonical_json(env) != record.encoded
            or env['seal'] != dict(algorithm='sha256', digest=c.seal_digest(env['core'], env['signature']))):
        raise ValueError('invalid exact record')
    return record


def _dispatch(db, operation, args):
    if operation == 'current_head':
        sequence, raw = db.execute('SELECT sequence,ref FROM heads WHERE ns=?', (args['namespace'],)).fetchone()
        return sequence, json.loads(raw)
    if operation == 'initial_head':
        return json.loads(db.execute('SELECT ref FROM bases WHERE ns=?', (args['namespace'],)).fetchone()[0])
    if operation == 'confirm_ledger':
        row = db.execute('SELECT ref FROM heads WHERE ns=?', (args['namespace'],)).fetchone()
        return row is not None and row[0] == c.canonical_json(args['head'])
    if operation not in ('persist', 'confirm'):
        raise ValueError('unknown operation')
    record = _record(args['encoded'])
    ref = c.canonical_json(record.ref)
    row = db.execute('SELECT encoded FROM records WHERE ref=?', (ref,)).fetchone()
    if operation == 'confirm' or row is not None:
        return row is not None and row[0] == record.encoded
    core = record.core
    c.uint(core['sequence'])
    ns = core['issuer_namespace']
    db.execute('BEGIN IMMEDIATE')
    try:
        head = db.execute('SELECT sequence,ref FROM heads WHERE ns=?', (ns,)).fetchone()
        if head is None or core['sequence'] != head[0]+1 or c.canonical_json(core['previous_head_ref']) != head[1]:
            raise ValueError('anchor sequence/head mismatch')
        db.execute('INSERT INTO records VALUES(?,?)', (ref, record.encoded))
        db.execute('UPDATE heads SET sequence=?,ref=? WHERE ns=?', (core['sequence'], ref, ns))
        db.execute('COMMIT')
    except BaseException:
        db.execute('ROLLBACK')
        raise
    return True


def _worker():
    db = None
    try:
        for line in sys.stdin.buffer:
            try:
                args = json.loads(line)
                operation = args.pop('operation')
                if db is None and operation == 'open':
                    db = _open(**args)
                    result = True
                else:
                    result = _dispatch(db, operation, args)
                print(json.dumps(dict(result=result)), flush=True)
            except Exception:
                print(json.dumps(dict(error='anchor request refused')), flush=True)
                return
    finally:
        if db is not None:
            db.close()


if __name__ == '__main__':
    _worker()
