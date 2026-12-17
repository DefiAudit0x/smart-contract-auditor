"""G3 crash drill: kill between SQLite commit and FAKE anchor append.

FAKE ANCHOR ONLY -- no live B2, no network, no bucket, no credentials, and
no claim that G3 is closed or that durability against real B2 is proven.

Requirement (LBS-CONSOLIDATED-SPEC-REV2-2026-12-11.md):
  * s6 (line 230): uncertain history blocks registration/permit; no permit
    before durable consistency; owner-signed reconciliation only.
  * s5.1 (line 213): both data and anchor durable/consistent before permit;
    recovery only by owner-signed reconciliation event, no automatic repair.
  * s9 Q4 (line 252): commit validates expected head, persists event bytes
    and independent anchor durably, then permits use; recovery only
    owner-signed ReconciliationEvent after comparing anchor and copies.
  * G3 row (line 699) remains OPEN/UNBUILT; this drill proves none of it
    closed. Real B2 conditional append, custody/anti-rollback, power-loss
    semantics beyond process kill, provider evidence and multi-writer
    remain outstanding per that row.

Real mechanisms exercised (no production code added):
  * Commit path: ProcessingGates.gate -> EventLog.append
    (w1/lbs/recovery.py:260-290). The ProcessingEvent transaction COMMITS
    in SQLite (recovery.py:272-281, registration.py:37-45 COMMIT on exit)
    and only then is _anchor_record called (recovery.py:282, 143-153:
    AnchorVerifier.persist + verify against the anchor port).
  * Permit/gate dependence on anchored head: EventLog.replay
    (recovery.py:155-165, 208-209) requires _uncertain()==False, per-record
    anchor confirm and anchor.current_head == SQLite head; gates.gate
    (w1/lbs/gates.py:137-237) issues permits only through that replayed log.
  * Reconciliation: EventLog.reconcile (recovery.py:292-365), the existing
    owner-signed path. It inserts the signed ReconciliationEvent, persists
    every prior record then the reconciliation record to the anchor
    (recovery.py:344-351), restores only owner-declared published/issued
    rows (recovery.py:357-364) and clears the uncertainty barrier. A permit
    whose publication crashed (gates.py:224-230) is never republished by
    reconciliation; it must be re-issued by a fresh gate call.

Why a test-local file-backed FAKE anchor: the existing stage3d LogAnchors
port is an in-memory dict, so a killed child's anchor state could neither
be observed nor survive in the parent. FileBackedFakeAnchor below keeps
the LogAnchors/AnchorProcess persist semantics (exact bytes, sequence /
previous-head chain, idempotent re-persist of an exact record) but stores
them in one JSON file in the test temp dir, opened per operation, so the
block point and post-kill divergence are read from disk. It is a fake
same-host test anchor only: NOT independent storage, NOT B2.

Kill determinism: the parent forks (Linux) after pre-crash controls. The
child reopens fresh SQLite connections to the same files, wraps the fake
anchor's persist, and -- only when the real append path reaches persist
for the 'preparation' gate-permit (i.e. after that event's SQLite COMMIT,
before the anchor file is touched) -- writes a marker file (fsynced, with
the SQLite head read back through the child's own connection) and blocks
forever. The parent waits for that marker file to exist (condition, not a
timed sleep toward the window), then sends SIGKILL to the child and
waitpid()s it. This is a real process death by signal, not an in-process
exception. Convention note: existing tests kill the AnchorProcess worker
in-process (test_lbs_stage3e.py:402-413); this drill goes further and
kills the process performing the commit itself.
"""
import json
import os
import signal
import sqlite3
import threading
import time
import unittest
from pathlib import Path

from tests import test_lbs_stage3d as d
from w1.lbs import canonical as c
from w1.lbs import ed25519 as ed
from w1.lbs import recovery as rec
from w1.lbs import rolekeys as rk
from w1.lbs.anchors import AnchorVerifier


class FileBackedFakeAnchor:
    """FAKE anchor only (no B2/network): LogAnchors semantics on disk.

    persist(record): exact record bytes keyed by sequence; a new record
    must extend the current fake head (sequence+1, previous_head_ref), an
    exact re-persist returns True without writing (AnchorProcess
    w1/lbs/anchor_process.py:173-175 semantics). confirm / confirm_ledger /
    current_head / initial_head mirror the port EventLog requires
    (w1/lbs/recovery.py:170, 202, 209; w1/lbs/anchors.py:17-33).
    """

    def __init__(self, path, base):
        self.path = Path(path)
        self.base = base
        if self.path.exists():
            self._load()
        else:
            self._save([])

    def _load(self):
        doc = json.loads(self.path.read_bytes())
        return [(int(r['sequence']), r['ref'], bytes.fromhex(r['encoded_hex']))
                for r in doc['records']]

    def _save(self, records):
        doc = {'fake_anchor': 'G3-TEST-ONLY-not-B2-not-independent',
               'base': c.primitive(self.base),
               'records': [dict(sequence=seq, ref=ref, encoded_hex=raw.hex())
                           for seq, ref, raw in sorted(records)]}
        raw = json.dumps(doc, sort_keys=True).encode()
        tmp = self.path.with_name(self.path.name + '.pending')
        with open(tmp, 'wb') as out:
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, self.path)
        fd = os.open(self.path.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _head(self, records):
        if not records:
            return 0, self.base
        seq, ref, _ = max(records)
        return seq, c.decode_value(c.SealRef, ref)

    def initial_head(self, namespace):
        return 0, self.base

    def current_head(self, namespace):
        return self._head(self._load())

    def confirm_ledger(self, namespace, head):
        return self.current_head(namespace)[1] == head

    def confirm(self, record):
        return any(ref == c.primitive(record.ref) and raw == record.encoded
                   for _, ref, raw in self._load())

    def persist(self, record):
        records = self._load()
        for seq, ref, raw in records:
            if ref == c.primitive(record.ref):
                return raw == record.encoded
        seq, head = self._head(records)
        if (record.core['sequence'] != seq + 1
                or record.core['previous_head_ref'] != c.primitive(head)):
            return False
        records.append((record.core['sequence'], c.primitive(record.ref), record.encoded))
        self._save(records)
        return True


class G3CrashDrillTests(d.GateFixture, unittest.TestCase):
    """Real ProcessingGates/EventLog paths; synthetic TEST authority only."""

    def setUp(self):
        super().setUp()
        # Replace the in-memory LogAnchors port (same log object, same
        # verifier) with the file-backed FAKE anchor, seeded with every
        # record the fixture already anchored through LogAnchors.bytes.
        self.fake_path = Path(self.tmp.name) / 'fake-anchor.json'
        self.fake = FileBackedFakeAnchor(self.fake_path, self.la.base)
        seeded = sorted((c.SignedRecord(raw) for raw in self.la.bytes.values()),
                        key=lambda r: r.core['sequence'])
        self.assertEqual([r.core['sequence'] for r in seeded],
                         list(range(1, len(seeded) + 1)))
        for record in seeded:
            self.assertIs(self.fake.persist(record), True)
        self.log.ports = self.fake
        self.log.anchor = AnchorVerifier(self.fake)
        self.assertEqual(self.log.replay()[0], self.fake.current_head(self.log.namespace)[1])

    # -- helpers ---------------------------------------------------------
    def _store_paths(self):
        return ((self.store, Path(self.tmp.name) / 'local.sqlite'),
                (self.b.store, Path(self.b.tmp.name) / 'receiver.sqlite'),
                (self.tc.store, Path(self.tc.tmp.name) / 'tickets.sqlite'))

    def _reopen_connections(self):
        for store, path in self._store_paths():
            store.db.close()
            store.db = sqlite3.connect(str(path), isolation_level=None, timeout=10)
            store.db.execute('PRAGMA synchronous=FULL')

    def _sqlite_head(self):
        row = self.store.db.execute('SELECT sequence,ref FROM heads WHERE ns=?',
                                     (self.log.namespace,)).fetchone()
        return row[0], c.decode_value(c.SealRef, json.loads(row[1]))

    def _swap_log(self, log):
        self.log = log
        self.gates.log = log
        self.consents.log = log
        self.registry.log = log

    def _owner_port(self, rows):
        pin, ctx = self.pin, self.log.context

        class OwnerPort:
            def authorize(_, history, context, payload, core):
                return context == ctx and history.pin == pin

            def confirm_reconciliation(_, history, payload, records):
                return tuple(records) == rows

        return OwnerPort()

    def _reconciliation_record(self, ids, allocation, rows):
        head = rows[-1].ref
        payload = rec.ReconciliationEvent(
            from_head=allocation.ref, new_head=head,
            evidence_refs=(self.ref('AnchorEvidence'),),
            published_refs=self._declared_published,
            issued_refs=self._declared_issued)
        core = rk._core(payload, self.log.context, dict(
            event_id=ids['ReconciliationEventID'], occurred_at=20,
            sequence=len(rows) + 1, previous_head_ref=head), True)
        return rk._envelope(core, ed.sign(self.root, c.signature_input(core)))

    # -- the drill -------------------------------------------------------
    def test_kill_between_sqlite_commit_and_fake_anchor_append_blocks_permits_then_reconciliation_restores_head(self):
        # Pre-crash controls: the same gate operations succeed when the
        # SQLite head and the FAKE anchor head agree.
        upload = self.gate('upload')
        dispatch = self.gate('dispatch', upload)
        self.assertEqual(self._sqlite_head(),
                         (dispatch.core['sequence'], dispatch.ref))
        self.assertEqual(self.fake.current_head(self.log.namespace),
                         (dispatch.core['sequence'], dispatch.ref))
        self.assertEqual([b['boundary'] for _, b in self.log.events('gate-permit')],
                         ['upload', 'dispatch'])

        # Owner-reconciliation allocation and declared projection are taken
        # BEFORE the incident (EventLog.allocate replays, so it cannot be
        # created while history is uncertain), following stage3d's helper.
        self._declared_published = tuple(
            r.ref for r, p in self.log.replay()[1] if type(p) is rec.ProcessingEvent)
        self._declared_issued = (upload.ref, dispatch.ref)
        rec_ids, rec_allocation = self.log.allocate(('ReconciliationEventID',), now=20)
        pre_crash_events = self.store.db.execute(
            'SELECT count(*) FROM events').fetchone()[0]

        # Child process: fresh SQLite connections, real gate append, and a
        # persist wrapper that blocks ONLY at the anchor call for the
        # 'preparation' gate-permit -- after its SQLite COMMIT returned,
        # before the fake anchor file is written.
        marker = Path(self.tmp.name) / 'g3-crash-marker.json'

        def is_target(record):
            if record.core.get('record_type') != 'ProcessingEvent':
                return False
            payload = record.core.get('payload') or {}
            if payload.get('action') != 'gate-permit':
                return False
            return json.loads(payload['bindings_json']).get('boundary') == 'preparation'

        pid = os.fork()
        if pid == 0:  # child: must die by SIGKILL below, never return here
            try:
                for store, path in self._store_paths():
                    store.db = sqlite3.connect(str(path), isolation_level=None, timeout=10)
                    store.db.execute('PRAGMA synchronous=FULL')
                real_persist = self.fake.persist

                def blocking_persist(record):
                    if is_target(record):
                        seq, ref_blob = self.store.db.execute(
                            'SELECT sequence,ref FROM heads WHERE ns=?',
                            (self.log.namespace,)).fetchone()
                        raw_marker = json.dumps(dict(
                            record_ref=c.primitive(record.ref),
                            sequence=record.core['sequence'],
                            previous=c.primitive(
                                c.decode_value(c.SealRef, record.core['previous_head_ref'])),
                            sqlite_sequence=seq,
                            sqlite_head=c.primitive(c.decode_value(c.SealRef, json.loads(ref_blob))),
                        ), sort_keys=True).encode()
                        tmp_marker = marker.with_name(marker.name + '.tmp')
                        with open(tmp_marker, 'wb') as out:
                            out.write(raw_marker)
                            out.flush()
                            os.fsync(out.fileno())
                        os.replace(tmp_marker, marker)
                        threading.Event().wait()  # parent SIGKILLs us here
                    return real_persist(record)

                self.fake.persist = blocking_persist
                self.gate('preparation', dispatch)
            except BaseException:
                pass
            os._exit(3)

        # Parent: wait for the deterministic marker (condition, not timing),
        # then really kill the child with SIGKILL.
        deadline = time.monotonic() + 30
        while not marker.exists():
            done, status = os.waitpid(pid, os.WNOHANG)
            self.assertEqual(done, 0, f'child died before kill window, status={status}')
            self.assertLess(time.monotonic(), deadline, 'child never reached kill window')
            time.sleep(0.005)
        crash = json.loads(marker.read_bytes())
        os.kill(pid, signal.SIGKILL)
        _, status = os.waitpid(pid, 0)
        self.assertTrue(os.WIFSIGNALED(status))
        self.assertEqual(os.WTERMSIG(status), signal.SIGKILL)

        crashed_ref = c.decode_value(c.SealRef, crash['record_ref'])
        crashed_seq = crash['sequence']
        # Window proven: SQLite (read back in the child at the block point
        # and again here after death) holds the committed event/head...
        self.assertEqual(crash['sqlite_head'], crash['record_ref'])
        self.assertEqual(crash['sqlite_sequence'], crashed_seq)
        self.assertEqual(self._sqlite_head(), (crashed_seq, crashed_ref))
        row = self.store.db.execute('SELECT encoded FROM events WHERE digest=?',
                                     (crashed_ref.digest,)).fetchone()
        self.assertIsNotNone(row)
        crashed = c.SignedRecord(row[0])
        self.assertEqual(crashed.ref, crashed_ref)
        # ...while the FAKE anchor head is exactly its predecessor: the
        # crashed permit's previous_head_ref, one sequence behind.
        anchor_seq, anchor_head = self.fake.current_head(self.log.namespace)
        self.assertEqual((anchor_seq, c.primitive(anchor_head)), (crashed_seq - 1, crash['previous']))
        self.assertIs(self.fake.confirm(crashed), False)
        # Publication/issuance never happened for the crashed permit.
        self.assertIsNone(self.store.db.execute(
            'SELECT 1 FROM stage3d_published WHERE event=?', (crashed.encoded,)).fetchone())
        self.assertIsNone(self.store.db.execute(
            'SELECT 1 FROM stage3d_issued WHERE permit=?', (crashed.encoded,)).fetchone())

        # Restart/reopen: fresh connections and a fresh EventLog on the
        # same files. Replay now fails closed on the unanchored record and
        # marks history uncertain (recovery.py:159-165, 201-202).
        self._reopen_connections()
        self._swap_log(rec.EventLog(self.store, self.ctx_a, self.signatures, self.fake))
        with self.assertRaisesRegex(ValueError, 'durable exact event anchor'):
            self.log.replay()
        # Permits blocked: the actual next gate operation that succeeded
        # in kind pre-crash (chained preparation after dispatch) is denied,
        # and no refusal can be appended onto uncertain history.
        with self.assertRaisesRegex(ValueError, 'uncertain history requires owner reconciliation'):
            self.gate('preparation', dispatch)
        with self.assertRaisesRegex(ValueError, 'owner reconciliation'):
            self.log.replay()
        self.assertEqual(self.store.db.execute(
            'SELECT count(*) FROM stage3d_published').fetchone()[0],
            len(self._declared_published))

        # Owner-signed reconciliation (existing EventLog.reconcile): it
        # appends the missing FAKE-anchor entries (crashed permit, then the
        # reconciliation record) and restores only the declared projection.
        rows = tuple(c.SignedRecord(r[0]) for r in self.store.db.execute(
            'SELECT encoded FROM events ORDER BY rowid')
            if c.SignedRecord(r[0]).core['issuer_namespace'] == self.log.namespace)
        record = self._reconciliation_record(rec_ids, rec_allocation, rows)
        self.log.owner = self._owner_port(rows)
        self.assertEqual(self.log.reconcile(record, expected_head=rec_allocation.ref),
                         record.ref)
        self.assertEqual(self._sqlite_head(), (record.core['sequence'], record.ref))
        self.assertEqual(self.fake.current_head(self.log.namespace),
                         (record.core['sequence'], record.ref))
        self.assertIs(self.fake.confirm(crashed), True)
        self.assertIs(self.fake.confirm_ledger(self.log.namespace, record.ref), True)
        # Committed event neither lost nor duplicated: exactly one extra
        # SQLite event (the reconciliation record) over the pre-crash count
        # plus the crashed event's own allocation+event (2).
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM events').fetchone()[0],
                         pre_crash_events + 3)
        self.assertEqual(self.store.db.execute(
            'SELECT count(*) FROM events WHERE encoded=?', (crashed.encoded,)).fetchone()[0], 1)
        # Crashed permit stays unpublished/unissued -- reconciliation never
        # fabricates publication (recovery.py:283-284, gates.py:224-226).
        self.assertEqual([r.ref for r, _ in self.log.events('gate-permit')],
                         [upload.ref, dispatch.ref])
        with self.assertRaisesRegex(ValueError, 'unissued'):
            self.gates._permit(crashed)

        # Permits re-evaluated per spec: unblocked. A fresh preparation
        # gate (new IDs, same predecessor) is issued and anchored.
        preparation = self.gate('preparation', dispatch)
        self.assertNotEqual(preparation.ref, crashed_ref)
        self.assertEqual(self.log.replay()[0], preparation.ref)
        self.assertEqual(self.fake.current_head(self.log.namespace),
                         (preparation.core['sequence'], preparation.ref))
        self.assertEqual([r.ref for r, _ in self.log.events('gate-permit')],
                         [upload.ref, dispatch.ref, preparation.ref])

        # Idempotence at the anchor layer: re-persisting the restored
        # history through the same port reconcile used writes nothing new,
        # and a second submission of the same owner event appends nothing
        # to the fake anchor or the SQLite event table (existing single-use
        # semantics, cf. test_lbs_stage3d.py:673 expecting a raise).
        before_anchor = self.fake_path.read_bytes()
        before_head = self.fake.current_head(self.log.namespace)
        before_events = self.store.db.execute('SELECT count(*) FROM events').fetchone()[0]
        for prior, _ in self.log.replay()[1]:
            self.assertIs(self.fake.persist(prior), True)
        self.assertEqual(self.fake_path.read_bytes(), before_anchor)
        self.assertEqual(self.fake.current_head(self.log.namespace), before_head)
        with self.assertRaises(ValueError):
            self.log.reconcile(record, expected_head=rec_allocation.ref)
        self.assertEqual(self.fake_path.read_bytes(), before_anchor)
        self.assertEqual(self.fake.current_head(self.log.namespace), before_head)
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM events').fetchone()[0],
                         before_events)

    def test_divergent_fake_anchor_head_fails_closed_under_reconciliation(self):
        # Tamper/divergence: the FAKE anchor head names a signed record
        # that is not any SQLite prefix. Reconciliation must refuse at the
        # anchor-persist layer and permits must stay blocked.
        upload = self.gate('upload')
        forged_ids, forged_allocation = self.log.allocate(('ProcessingEventID',), now=20)
        rec_ids, rec_allocation = self.log.allocate(('ReconciliationEventID',), now=20)
        anchor_seq, anchor_head = self.fake.current_head(self.log.namespace)
        payload = rec.ProcessingEvent(action='forged', bindings_json='{}')
        core = rk._core(payload, self.log.context, dict(
            event_id=forged_ids['ProcessingEventID'], occurred_at=20,
            sequence=anchor_seq + 1, previous_head_ref=anchor_head), True)
        forged = rk._envelope(core, self.signatures.sign(
            self.log.context, c.signature_input(core)))
        self.assertIs(self.fake.persist(forged), True)
        self.assertEqual(self.fake.current_head(self.log.namespace),
                         (forged.core['sequence'], forged.ref))
        self.assertNotEqual(self._sqlite_head()[1], forged.ref)  # not a SQLite prefix head
        before_anchor = self.fake_path.read_bytes()
        before_events = self.store.db.execute('SELECT count(*) FROM events').fetchone()[0]

        self._declared_published = ()
        self._declared_issued = ()
        rows = tuple(c.SignedRecord(r[0]) for r in self.store.db.execute(
            'SELECT encoded FROM events ORDER BY rowid')
            if c.SignedRecord(r[0]).core['issuer_namespace'] == self.log.namespace)
        # Declared projection is only reached after anchoring, which fails;
        # rows/new_head name the genuine SQLite head.
        record = self._reconciliation_record(rec_ids, rec_allocation, rows)
        self.log.owner = self._owner_port(rows)
        with self.assertRaisesRegex(ValueError, 'uncertain history|ledger sequence|anchor|persistence'):
            self.log.reconcile(record, expected_head=rec_allocation.ref)
        # Fail closed: fake anchor contents unchanged, history uncertain,
        # and the gate operation is denied.
        self.assertEqual(self.fake_path.read_bytes(), before_anchor)
        self.assertEqual(self.fake.current_head(self.log.namespace),
                         (forged.core['sequence'], forged.ref))
        with self.assertRaisesRegex(ValueError, 'owner reconciliation'):
            self.log.replay()
        with self.assertRaisesRegex(ValueError, 'owner reconciliation'):
            self.gate('dispatch', upload)
        # Existing reconcile inserts its own event before the anchor loop
        # (recovery.py:336-346); assert that precisely, no duplicate of it.
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM events').fetchone()[0],
                         before_events + 1)
        self.assertEqual(self.store.db.execute(
            'SELECT count(*) FROM events WHERE encoded=?', (record.encoded,)).fetchone()[0], 1)
        self.assertIs(self.fake.confirm(record), False)
