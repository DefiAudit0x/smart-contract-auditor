"""Closure Batch 3: anchor durability, trusted capture, consent ledger.

Local mechanisms only; no independent infrastructure is created:

- G3 anchor log: append-only sequence with hash-chain linkage and
  conditional append on the expected head (compare-and-swap), so two
  writers racing on one head cannot both succeed; recovery verifies
  the chain and reconciles a local tail against the anchor, reporting
  forks and uncertain (unanchored) suffixes instead of guessing. It
  proves no independent custody, power-loss behaviour, or real
  multiwriter deployment. Those remain OPEN-G3. D-ANCHOR-INFRA
  option A was settled 2026-12-30 and closes no step.
- G4 capture/clock: a clock adapter that only accepts readings from a
  named source with a bounded uncertainty, rejects rollback against a
  durable fence, and validates capture freshness
  (observed_at <= now < expires_at, age and uncertainty bounded).
  It deploys no real clock source and captures nothing live.
  Trusted-source deployment and live evidence remain OPEN-G4.
  D-TRUSTED-CLOCK and D-CAPTURE-METHOD option A were settled
  2026-12-30 and close no step.
- G2 durability completion: a consent event ledger (grant/deny/
  withdraw) whose whole state encodes to checksummed bytes for atomic
  caller persistence; restoring it preserves latest-wins semantics,
  expiry, and rollback rejection across restart. It authenticates no
  consenting party and provides no UI. Identity/schema/UI remain
  OPEN-G2. D-CONSENT-SEMANTICS option A was settled 2026-12-30
  and closes no step.

G2, G3 and G4 remain OPEN. Q6 remains GATE FAIL / DO NOT QUALIFY.
Passing these local tests closes no gate and no closing step.
"""
from dataclasses import dataclass, replace

from .closure_batch2 import ALLOWED, DENIED, Decision, DurableConsentFence


def _is_uint(value):
    return type(value) is int and value >= 0


def _is_name(value):
    return type(value) is str and bool(value) and value == value.strip()


def _checksum(text):
    total = 0
    for char in text:
        total = (total * 131 + ord(char)) % 4294967296
    return total


def _parse_uint(text):
    value = 0
    for char in text:
        value = value * 10 + (ord(char) - 48)
    return value


# ------------------------------------------------------------------ G3

@dataclass(frozen=True)
class AnchorEntry:
    sequence: int
    record_id: str
    record_digest: str
    previous_digest: str
    entry_digest: str


@dataclass(frozen=True)
class AnchorLog:
    entries: tuple = ()

    @property
    def head_digest(self):
        if not self.entries:
            return "genesis"
        return self.entries[-1].entry_digest

    @property
    def next_sequence(self):
        return len(self.entries) + 1


def _entry_digest(sequence, record_id, record_digest, previous_digest):
    body = "|".join((f"{sequence}", record_id, record_digest,
                     previous_digest))
    return f"{_checksum(body):08x}"


def anchor_append(log, record_id, record_digest, *, expected_head):
    """Conditional append: succeeds only if ``expected_head`` is the
    current head. A second writer holding a stale head is refused, so
    concurrent writers cannot silently fork the log."""
    if type(log) is not AnchorLog:
        raise ValueError("AnchorLog required")
    if not _is_name(record_id) or not _is_name(record_digest):
        raise ValueError("record_id and record_digest required")
    if "|" in record_id or "|" in record_digest:
        raise ValueError("record fields must not contain separators")
    if expected_head != log.head_digest:
        raise ValueError("anchor head moved: conditional append refused")
    for entry in log.entries:
        if entry.record_id == record_id:
            if entry.record_digest == record_digest:
                return log  # idempotent replay of the same record
            raise ValueError("record_id already anchored with other digest")
    sequence = log.next_sequence
    entry = AnchorEntry(
        sequence=sequence, record_id=record_id,
        record_digest=record_digest, previous_digest=log.head_digest,
        entry_digest=_entry_digest(sequence, record_id, record_digest,
                                   log.head_digest))
    return replace(log, entries=log.entries + (entry,))


def anchor_problems(log):
    """Verify sequence continuity and hash-chain linkage."""
    if type(log) is not AnchorLog:
        return ["AnchorLog required"]
    problems = []
    previous = "genesis"
    seen = []
    for index, entry in enumerate(log.entries):
        if entry.sequence != index + 1:
            problems.append("sequence gap at position " + f"{index + 1}")
        if entry.previous_digest != previous:
            problems.append("chain break at sequence "
                            + f"{entry.sequence}")
        expected = _entry_digest(entry.sequence, entry.record_id,
                                 entry.record_digest,
                                 entry.previous_digest)
        if entry.entry_digest != expected:
            problems.append("entry digest mismatch at sequence "
                            + f"{entry.sequence}")
        if entry.record_id in seen:
            problems.append("duplicate record_id " + entry.record_id)
        seen.append(entry.record_id)
        previous = entry.entry_digest
    return problems


@dataclass(frozen=True)
class RecoveryReport:
    outcome: str  # RECOVERED / FORK / UNCERTAIN_TAIL / CORRUPT
    anchored_through: int
    uncertain_record_ids: tuple = ()
    reasons: tuple = ()


def recover(local_log, anchor_log):
    """Reconcile a local log against the anchor after a crash.

    The anchor is authoritative for what is durable. Local entries
    beyond the anchored prefix are uncertain (committed locally, never
    anchored) and must be reconciled by the owner, never auto-trusted.
    A local entry conflicting with the anchor at the same sequence is
    a fork and blocks recovery."""
    for label, log in (("local", local_log), ("anchor", anchor_log)):
        problems = anchor_problems(log)
        if problems:
            return RecoveryReport(
                "CORRUPT", 0, (),
                tuple(label + ": " + p for p in problems))
    common = 0
    for local_entry, anchor_entry in zip(local_log.entries,
                                         anchor_log.entries):
        if local_entry != anchor_entry:
            return RecoveryReport(
                "FORK", common, (),
                ("local and anchor diverge at sequence "
                 + f"{common + 1}",))
        common += 1
    if len(local_log.entries) > len(anchor_log.entries):
        uncertain = tuple(e.record_id
                          for e in local_log.entries[common:])
        return RecoveryReport(
            "UNCERTAIN_TAIL", common, uncertain,
            ("local entries past the anchor head are not durable",))
    if len(anchor_log.entries) > len(local_log.entries):
        return RecoveryReport(
            "RECOVERED", len(anchor_log.entries), (),
            ("local log behind anchor; adopt anchor head",))
    return RecoveryReport("RECOVERED", common, (), ("logs agree",))


# ------------------------------------------------------------------ G4

@dataclass(frozen=True)
class ClockReading:
    source: str
    observed_at: int
    uncertainty: int  # seconds, symmetric bound


@dataclass
class TrustedClockAdapter:
    """Accepts readings only from one named source, with bounded
    uncertainty, and never lets accepted time move backwards."""
    source: str
    max_uncertainty: int
    fence: object = None

    def __post_init__(self):
        if not _is_name(self.source):
            raise ValueError("clock source required")
        if not _is_uint(self.max_uncertainty):
            raise ValueError("max_uncertainty must be a non-negative int")
        if self.fence is None:
            self.fence = DurableConsentFence()

    def accept(self, reading):
        if type(reading) is not ClockReading:
            return Decision(DENIED, ("ClockReading required",))
        if reading.source != self.source:
            return Decision(DENIED, ("untrusted clock source",))
        if not _is_uint(reading.observed_at):
            return Decision(DENIED, ("observed_at must be a uint",))
        if not _is_uint(reading.uncertainty):
            return Decision(DENIED, ("uncertainty must be a uint",))
        if reading.uncertainty > self.max_uncertainty:
            return Decision(DENIED, ("clock uncertainty too large",))
        try:
            self.fence.commit(reading.observed_at)
        except ValueError:
            return Decision(DENIED, ("clock rollback rejected",))
        return Decision(ALLOWED, ("reading from " + self.source,))

    def encode_state(self):
        return self.fence.encode_state()

    @classmethod
    def restore(cls, source, max_uncertainty, raw_state):
        adapter = cls(source=source, max_uncertainty=max_uncertainty)
        adapter.fence = DurableConsentFence.decode_state(raw_state)
        return adapter


@dataclass(frozen=True)
class CaptureRecord:
    capture_id: str
    source_ref: str
    content_digest: str
    observed_at: int
    expires_at: int
    clock_source: str
    uncertainty: int


def validate_capture(record, *, now, max_age, clock_source,
                     max_uncertainty):
    """Freshness gate for one capture: observed_at <= now < expires_at,
    age within max_age, named clock source, bounded uncertainty. The
    uncertainty bound is charged against freshness: a capture whose
    earliest possible observation is already too old is refused."""
    if type(record) is not CaptureRecord:
        return Decision(DENIED, ("CaptureRecord required",))
    if not _is_name(record.capture_id) or not _is_name(record.source_ref):
        return Decision(DENIED, ("capture_id and source_ref required",))
    if not _is_name(record.content_digest):
        return Decision(DENIED, ("content_digest required",))
    if not _is_uint(now) or not _is_uint(max_age):
        return Decision(DENIED, ("now/max_age must be uints",))
    if record.clock_source != clock_source:
        return Decision(DENIED, ("capture clock source not trusted",))
    if not _is_uint(record.uncertainty) \
            or record.uncertainty > max_uncertainty:
        return Decision(DENIED, ("capture uncertainty too large",))
    if not _is_uint(record.observed_at) or not _is_uint(record.expires_at):
        return Decision(DENIED, ("capture times must be uints",))
    if record.observed_at > now:
        return Decision(DENIED, ("capture observed in the future",))
    if now >= record.expires_at:
        return Decision(DENIED, ("capture expired",))
    if now - record.observed_at > max_age:
        return Decision(DENIED, ("capture too old",))
    if now - (record.observed_at - record.uncertainty) > max_age:
        return Decision(DENIED,
                        ("capture too old within clock uncertainty",))
    return Decision(ALLOWED, ("capture " + record.capture_id,))


# ------------------------------------------------------------------ G2

_LEDGER_MAGIC = "lbs-consent-ledger-v1"
_EVENT_KINDS = ("grant", "deny", "withdraw")


@dataclass(frozen=True)
class ConsentEvent:
    kind: str
    subject: str
    scope: str
    at: int
    expires_at: object = None  # grants only


@dataclass
class DurableConsentLedger:
    """Latest-wins consent ledger with restorable, checksummed state.

    The caller must persist ``encode_state()`` atomically after every
    event; without that persistence durability is the caller's. A
    withdrawn or denied consent is never revived by an older grant,
    and rollback of event time is rejected by the embedded fence."""
    events: tuple = ()
    fence: object = None

    def __post_init__(self):
        if self.fence is None:
            self.fence = DurableConsentFence()

    def record(self, event):
        if type(event) is not ConsentEvent:
            raise ValueError("ConsentEvent required")
        if event.kind not in _EVENT_KINDS:
            raise ValueError("unknown consent event kind")
        if not _is_name(event.subject) or not _is_name(event.scope):
            raise ValueError("subject and scope required")
        if "|" in event.subject or "|" in event.scope:
            raise ValueError("consent fields must not contain separators")
        if not _is_uint(event.at):
            raise ValueError("event time must be a uint")
        if event.kind == "grant":
            if not _is_uint(event.expires_at) \
                    or event.expires_at <= event.at:
                raise ValueError("grant must expire after its start")
        elif event.expires_at is not None:
            raise ValueError("only grants carry expiry")
        self.fence.commit(event.at)  # rollback rejected before append
        self.events = self.events + (event,)
        return self.encode_state()

    def current(self, subject, scope, now):
        """Gate semantics: sampling ``now`` advances the fence even on
        denial, so rolling time back cannot revive an expired grant."""
        if not _is_uint(now):
            return Decision(DENIED, ("now must be a uint",))
        try:
            self.fence.commit(now)
        except ValueError:
            return Decision(DENIED, ("consent clock rollback rejected",))
        latest = None
        for event in self.events:
            if event.subject == subject and event.scope == scope:
                latest = event
        if latest is None:
            return Decision(DENIED, ("no consent recorded",))
        if latest.kind != "grant":
            return Decision(DENIED, ("consent " + latest.kind + " is latest",))
        if now >= latest.expires_at:
            return Decision(DENIED, ("consent grant expired",))
        return Decision(ALLOWED, ("consent grant live",))

    def encode_state(self):
        lines = [_LEDGER_MAGIC,
                 self.fence.encode_state().decode()]
        for event in self.events:
            expiry = "none" if event.expires_at is None \
                else f"{event.expires_at}"
            lines.append("|".join((event.kind, event.subject,
                                   event.scope, f"{event.at}", expiry)))
        body = "\n".join(lines)
        return (body + "\n" + f"{_checksum(body)}").encode()

    @classmethod
    def decode_state(cls, raw):
        if type(raw) is not bytes:
            raise ValueError("ledger state must be bytes")
        try:
            text = raw.decode()
        except UnicodeDecodeError:
            raise ValueError("ledger state is not valid text")
        lines = text.split("\n")
        if len(lines) < 3 or lines[0] != _LEDGER_MAGIC:
            raise ValueError("unknown ledger state format")
        body = "\n".join(lines[:-1])
        if not lines[-1].isdigit() \
                or _checksum(body) != _parse_uint(lines[-1]):
            raise ValueError("ledger state checksum mismatch")
        fence = DurableConsentFence.decode_state(lines[1].encode())
        events = []
        for line in lines[2:-1]:
            parts = line.split("|")
            if len(parts) != 5 or parts[0] not in _EVENT_KINDS:
                raise ValueError("invalid consent event in state")
            if not parts[3].isdigit():
                raise ValueError("invalid consent event time")
            if parts[4] == "none":
                expiry = None
            elif parts[4].isdigit():
                expiry = _parse_uint(parts[4])
            else:
                raise ValueError("invalid consent expiry")
            events.append(ConsentEvent(
                kind=parts[0], subject=parts[1], scope=parts[2],
                at=_parse_uint(parts[3]), expires_at=expiry))
        ledger = cls(events=tuple(events), fence=fence)
        return ledger
