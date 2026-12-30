"""Closure Batch 3: anchor durability, trusted capture, consent ledger.

Local mechanisms only; no independent infrastructure is created:

- G3 anchor log: append-only sequence with hash-chain linkage and
  conditional append on the expected head (compare-and-swap), so two
  writers racing on one head cannot both succeed; an idempotent
  replay of an already-anchored record is recognised before the
  expected-head check, so a retry with a stale head still succeeds
  without appending. Recovery verifies the chain and reconciles a
  local tail against the anchor, reporting forks and uncertain
  (unanchored) suffixes instead of guessing. It proves no
  independent custody, power-loss behaviour, or real multiwriter
  deployment. Those remain OPEN-G3. D-ANCHOR-INFRA option A was
  settled 2026-12-30 and closes no step.
- G4 capture/clock: a clock adapter that only accepts readings from a
  named source with a bounded uncertainty, rejects rollback against a
  durable fence, rejects a forward jump past an explicit cap
  (``max_future_jump``, default ``DEFAULT_MAX_FUTURE_JUMP`` seconds)
  relative to the fence high-water mark without advancing the fence,
  and validates capture freshness (hex content digest,
  observed_at < expires_at, observed_at <= now < expires_at, age and
  uncertainty bounded). It deploys no real clock source and captures
  nothing live. Trusted-source deployment and live evidence remain
  OPEN-G4. D-TRUSTED-CLOCK and D-CAPTURE-METHOD option A were settled
  2026-12-30 and close no step.
- G2 durability completion: a consent event ledger (grant/deny/
  withdraw) whose whole state encodes to checksummed bytes for atomic
  caller persistence; restoring it validates event order, event time
  against the fence high-water mark, and expiry rules, and preserves
  latest-by-timestamp semantics, expiry, rollback rejection, and the
  same explicit future-jump cap across restart. It authenticates no
  consenting party and provides no UI. Identity/schema/UI remain
  OPEN-G2. D-CONSENT-SEMANTICS option A was settled 2026-12-30
  and closes no step.

Field values that enter a delimited encoding (consent subject/scope,
anchor record_id/record_digest) must not contain ``|`` or a newline,
so one field can never inject extra fields or records. The
future-jump cap is policy, not persisted state: callers restoring an
adapter or ledger must pass the cap they intend (a larger cap is the
operator-verified way to resume after a legitimate long gap; a
rejected jump never advances the fence). The cap bounds jumps from
an established high-water mark only; the first accepted reading or
event establishes that anchor and cannot be capped without a trusted
reference time, which this local mechanism does not have.

G2, G3 and G4 remain OPEN. Q6 remains GATE FAIL / DO NOT QUALIFY.
Passing these local tests closes no gate and no closing step.
"""
from dataclasses import dataclass, replace

from .closure_batch2 import ALLOWED, DENIED, Decision, DurableConsentFence


def _is_uint(value):
    return type(value) is int and value >= 0


def _is_name(value):
    return type(value) is str and bool(value) and value == value.strip()


_DELIMITERS = ("|", "\n", "\r")


def _is_field(value):
    """A value safe to place in a ``|``/newline-delimited encoding:
    non-empty, no surrounding whitespace, and no delimiter that
    could inject extra fields or records."""
    return _is_name(value) \
        and not any(delim in value for delim in _DELIMITERS)


def _is_hex_digest(value):
    """Even-length hex (byte-aligned), no ``0x`` prefix."""
    return type(value) is str and len(value) >= 2 \
        and len(value) % 2 == 0 \
        and all(char in "0123456789abcdefABCDEF" for char in value)


def _is_uint_text(text):
    return type(text) is str and bool(text) \
        and all("0" <= char <= "9" for char in text)


# Default bound, in seconds, on how far one accepted clock reading,
# consent event, or consent gate sample may jump ahead of the fence
# high-water mark. Callers with a legitimately longer cadence pass a
# larger explicit ``max_future_jump``; the cap is not persisted, so
# it must be passed again on restore/decode.
DEFAULT_MAX_FUTURE_JUMP = 86_400


def _check_future_jump_cap(cap):
    if not _is_uint(cap):
        raise ValueError("max_future_jump must be a non-negative int")


def _future_jump_exceeded(high_water, value, cap):
    return high_water is not None and value - high_water > cap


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
    concurrent writers cannot silently fork the log. Idempotency is
    recognised before the expected-head check: replaying an
    already-anchored record with the same digest returns the log
    unchanged even if the caller's head is stale, and reusing the
    record_id with another digest is a conflict either way."""
    if type(log) is not AnchorLog:
        raise ValueError("AnchorLog required")
    if not _is_field(record_id) or not _is_field(record_digest):
        raise ValueError(
            "record_id and record_digest required, without "
            "separators or newlines")
    for entry in log.entries:
        if entry.record_id == record_id:
            if entry.record_digest == record_digest:
                return log  # idempotent replay of the same record
            raise ValueError("record_id already anchored with other digest")
    if expected_head != log.head_digest:
        raise ValueError("anchor head moved: conditional append refused")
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
        if not _is_field(entry.record_id) \
                or not _is_field(entry.record_digest):
            problems.append("record field with separator or newline "
                            "at sequence " + f"{entry.sequence}")
        if type(entry.record_id) is str \
                and type(entry.record_digest) is str \
                and type(entry.previous_digest) is str:
            expected = _entry_digest(entry.sequence, entry.record_id,
                                     entry.record_digest,
                                     entry.previous_digest)
            if entry.entry_digest != expected:
                problems.append("entry digest mismatch at sequence "
                                + f"{entry.sequence}")
        if entry.record_id in seen:
            problems.append("duplicate record_id "
                            + f"{entry.record_id}")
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
    uncertainty, and never lets accepted time move backwards. A
    reading jumping more than ``max_future_jump`` seconds (default
    ``DEFAULT_MAX_FUTURE_JUMP``) past the fence high-water mark is
    denied without advancing the fence, so one far-future reading
    cannot poison it and lock out later legitimate readings; pass a
    larger explicit cap for a legitimately longer cadence. The first
    accepted reading establishes the high-water mark and is not
    capped: there is no trusted reference time to cap it against."""
    source: str
    max_uncertainty: int
    fence: object = None
    max_future_jump: int = DEFAULT_MAX_FUTURE_JUMP

    def __post_init__(self):
        if not _is_name(self.source):
            raise ValueError("clock source required")
        if not _is_uint(self.max_uncertainty):
            raise ValueError("max_uncertainty must be a non-negative int")
        _check_future_jump_cap(self.max_future_jump)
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
        if not _is_uint(self.max_future_jump):
            return Decision(DENIED, ("max_future_jump must be a uint",))
        high_water = getattr(self.fence, "high_water", None)
        if high_water is not None and not _is_uint(high_water):
            return Decision(DENIED, ("clock fence state invalid",))
        if _future_jump_exceeded(high_water, reading.observed_at,
                                 self.max_future_jump):
            return Decision(
                DENIED, ("clock future jump exceeds cap",))
        try:
            self.fence.commit(reading.observed_at)
        except ValueError:
            return Decision(DENIED, ("clock rollback rejected",))
        return Decision(ALLOWED, ("reading from " + self.source,))

    def encode_state(self):
        return self.fence.encode_state()

    @classmethod
    def restore(cls, source, max_uncertainty, raw_state, *,
                max_future_jump=DEFAULT_MAX_FUTURE_JUMP):
        """Rebuild from encoded fence state. The cap is policy, not
        persisted state, so pass the intended ``max_future_jump``
        again here (a larger, operator-verified cap resumes after a
        legitimate long gap)."""
        adapter = cls(source=source, max_uncertainty=max_uncertainty,
                      max_future_jump=max_future_jump)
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
    """Freshness gate for one capture: even-length hex content
    digest, observed_at < expires_at, observed_at <= now <
    expires_at, age within max_age, named clock source, bounded
    uncertainty. The uncertainty bound is charged against freshness:
    a capture whose earliest possible observation is already too old
    is refused."""
    if type(record) is not CaptureRecord:
        return Decision(DENIED, ("CaptureRecord required",))
    if not _is_name(record.capture_id) or not _is_name(record.source_ref):
        return Decision(DENIED, ("capture_id and source_ref required",))
    if not _is_hex_digest(record.content_digest):
        return Decision(
            DENIED, ("content_digest must be even-length hex",))
    if not _is_uint(now) or not _is_uint(max_age) \
            or not _is_uint(max_uncertainty):
        return Decision(
            DENIED, ("now/max_age/max_uncertainty must be uints",))
    if not _is_name(record.clock_source) \
            or record.clock_source != clock_source:
        return Decision(DENIED, ("capture clock source not trusted",))
    if not _is_uint(record.uncertainty) \
            or record.uncertainty > max_uncertainty:
        return Decision(DENIED, ("capture uncertainty too large",))
    if not _is_uint(record.observed_at) or not _is_uint(record.expires_at):
        return Decision(DENIED, ("capture times must be uints",))
    if record.expires_at <= record.observed_at:
        return Decision(
            DENIED, ("capture expires_at must be after observed_at",))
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


def _validate_consent_event(event):
    if type(event) is not ConsentEvent:
        raise ValueError("ConsentEvent required")
    if event.kind not in _EVENT_KINDS:
        raise ValueError("unknown consent event kind")
    if not _is_field(event.subject) or not _is_field(event.scope):
        raise ValueError(
            "subject and scope required, without separators or "
            "newlines")
    if not _is_uint(event.at):
        raise ValueError("event time must be a uint")
    if event.kind == "grant":
        if not _is_uint(event.expires_at) \
                or event.expires_at <= event.at:
            raise ValueError("grant must expire after its start")
    elif event.expires_at is not None:
        raise ValueError("only grants carry expiry")


def _validate_consent_events(events, high_water):
    """Whole-ledger invariants, checked on encode and on decode so
    crafted or directly-constructed state cannot smuggle in what
    ``record`` would have refused: every event individually valid,
    event times nondecreasing in ledger order, and no event past
    the fence high-water mark (an event implies the fence was
    committed at its time, so events with no high-water mark are
    invalid too)."""
    if high_water is not None and not _is_uint(high_water):
        raise ValueError("consent fence state invalid")
    previous_at = None
    for event in events:
        _validate_consent_event(event)
        if previous_at is not None and event.at < previous_at:
            raise ValueError("consent events out of order in state")
        if high_water is None or event.at > high_water:
            raise ValueError(
                "consent event past fence high-water mark")
        previous_at = event.at


@dataclass
class DurableConsentLedger:
    """Latest-by-timestamp consent ledger with restorable,
    checksummed state.

    The caller must persist ``encode_state()`` atomically after every
    event; without that persistence durability is the caller's. A
    withdrawn or denied consent is never revived by an older grant,
    and rollback of event time is rejected by the embedded fence. An
    event or gate sample jumping more than ``max_future_jump``
    seconds (default ``DEFAULT_MAX_FUTURE_JUMP``) past the fence
    high-water mark is refused without advancing the fence, so one
    far-future sample cannot poison it; pass a larger explicit cap
    for a legitimately longer cadence. The first event establishes
    the high-water mark and is not capped."""
    events: tuple = ()
    fence: object = None
    max_future_jump: int = DEFAULT_MAX_FUTURE_JUMP

    def __post_init__(self):
        _check_future_jump_cap(self.max_future_jump)
        if self.fence is None:
            self.fence = DurableConsentFence()

    def _high_water(self):
        high_water = getattr(self.fence, "high_water", None)
        if high_water is not None and not _is_uint(high_water):
            raise ValueError("consent fence state invalid")
        return high_water

    def record(self, event):
        _validate_consent_event(event)
        _check_future_jump_cap(self.max_future_jump)
        high_water = self._high_water()
        # Refuse to append onto state record() itself could never
        # have produced, before touching the fence.
        _validate_consent_events(self.events, high_water)
        if _future_jump_exceeded(high_water, event.at,
                                 self.max_future_jump):
            raise ValueError("consent future jump exceeds cap")
        self.fence.commit(event.at)  # rollback rejected before append
        self.events = self.events + (event,)
        return self.encode_state()

    def current(self, subject, scope, now):
        """Gate semantics: sampling ``now`` advances the fence even on
        denial, so rolling time back cannot revive an expired grant.
        A sample jumping past the future-jump cap is denied without
        advancing the fence. The deciding event is the matching one
        with the greatest timestamp at or before ``now``; ties break
        by ledger position (later wins), so selection is
        deterministic even for directly-constructed event tuples."""
        if not _is_uint(now):
            return Decision(DENIED, ("now must be a uint",))
        if not _is_uint(self.max_future_jump):
            return Decision(DENIED, ("max_future_jump must be a uint",))
        try:
            high_water = self._high_water()
        except ValueError:
            return Decision(DENIED, ("consent fence state invalid",))
        if _future_jump_exceeded(high_water, now,
                                 self.max_future_jump):
            return Decision(
                DENIED, ("consent future jump exceeds cap",))
        try:
            self.fence.commit(now)
        except ValueError:
            return Decision(DENIED, ("consent clock rollback rejected",))
        latest = None
        latest_key = None
        for index, event in enumerate(self.events):
            if event.subject != subject or event.scope != scope:
                continue
            if not _is_uint(event.at) or event.at > now:
                continue  # not yet in effect at the sampled time
            key = (event.at, index)
            if latest_key is None or key > latest_key:
                latest = event
                latest_key = key
        if latest is None:
            return Decision(DENIED, ("no consent recorded",))
        if latest.kind != "grant":
            return Decision(
                DENIED, ("consent " + f"{latest.kind}" + " is latest",))
        if not _is_uint(latest.expires_at) or now >= latest.expires_at:
            return Decision(DENIED, ("consent grant expired",))
        return Decision(ALLOWED, ("consent grant live",))

    def encode_state(self):
        _validate_consent_events(self.events, self._high_water())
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
    def decode_state(cls, raw, *,
                     max_future_jump=DEFAULT_MAX_FUTURE_JUMP):
        """Restore from encoded state, validating more than the
        checksum: subject/scope carry no delimiters, event times are
        nondecreasing in ledger order and none is past the fence
        high-water mark, and expiry rules hold (grants expire after
        their start; only grants carry expiry). A checksummed but
        semantically impossible state is refused, so an older grant
        appended after a withdrawal cannot revive consent. The cap
        is policy, not persisted state, so pass the intended
        ``max_future_jump`` again here; it bounds future events and
        samples, and is not applied retroactively to recorded
        history."""
        _check_future_jump_cap(max_future_jump)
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
        if not _is_uint_text(lines[-1]) \
                or _checksum(body) != _parse_uint(lines[-1]):
            raise ValueError("ledger state checksum mismatch")
        fence = DurableConsentFence.decode_state(lines[1].encode())
        events = []
        for line in lines[2:-1]:
            parts = line.split("|")
            if len(parts) != 5 or parts[0] not in _EVENT_KINDS:
                raise ValueError("invalid consent event in state")
            if not _is_uint_text(parts[3]):
                raise ValueError("invalid consent event time")
            if parts[4] == "none":
                expiry = None
            elif _is_uint_text(parts[4]):
                expiry = _parse_uint(parts[4])
            else:
                raise ValueError("invalid consent expiry")
            events.append(ConsentEvent(
                kind=parts[0], subject=parts[1], scope=parts[2],
                at=_parse_uint(parts[3]), expires_at=expiry))
        _validate_consent_events(events, fence.high_water)
        return cls(events=tuple(events), fence=fence,
                   max_future_jump=max_future_jump)
