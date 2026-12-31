"""G2 local UI/API consent module: grant / deny / withdraw / status.

Integration-only adapter between a local UI/API layer and the
existing ``DurableConsentLedger`` (closure_batch3). It adds the
authenticated-identity interface the ledger deliberately lacks:

- An ``identity_verifier`` callable is REQUIRED at construction;
  there is no default and no label-only mode. The verifier receives
  the caller's opaque credential (e.g. a session token resolved by
  the hosting UI/API) and must return an ``AuthenticatedIdentity``
  for a verified party, or ``None``. Anything else -- a bare subject
  string, ``True``, a dict, an expired identity, or a verifier that
  raises -- is rejected fail-closed. A caller presenting an
  ``AuthenticatedIdentity`` object as its credential is also
  rejected: identity objects are verifier output, never caller input,
  so a forged label cannot authenticate itself.
- The consent subject is taken ONLY from the verified identity.
  A caller-supplied ``claimed_subject`` (e.g. a form field) is never
  trusted; when present it must equal the verified subject or the
  request is rejected, and it is never recorded.
- Every event binds subject + scope exactly, and a grant must carry
  a finite ``expires_at`` after the current time (optionally capped
  by ``max_grant_seconds``); there is no indefinite grant. Deny and
  withdraw carry no expiry, per the ledger rules. Status is allowed
  only for the exact verified subject and scope inside the grant
  window; expiry, deny, and withdraw all read DENIED.
- Time comes from an injected ``clock`` callable (server time by
  default), never from the request, so a caller cannot backdate a
  grant or revive an expired one. Ledger rollback / future-jump
  refusals surface as rejections, not silent acceptance.
- Mutations (including the fence advance a status sample performs)
  are handed to an optional ``persist`` callback with the encoded
  ledger state; if persistence raises, the in-memory ledger is
  rolled back to its pre-request snapshot and the request fails
  closed. Without a persist callback the caller must persist
  ``state_bytes()`` atomically itself.

Known limitations, stated not hidden: this module authenticates
nobody by itself -- the strength of authentication is exactly the
injected verifier's, and no real identity provider, session, UI, or
HTTP route is wired here. Consent state is not anchored externally,
so replaying an older valid state snapshot can still revive consent
(amendment A5 remains unimplemented; see closure_g2_local). Schema
adoption (ConsentAuthority leaf schema) also remains OPEN. This
integration-kind local module therefore closes nothing: G2 remains
OPEN, 0/35 steps closed, Q6 remains GATE FAIL / DO NOT QUALIFY.
"""
import threading
import time
from dataclasses import dataclass

from .closure_batch2 import ALLOWED, DENIED
from .closure_batch3 import ConsentEvent, DurableConsentLedger
from .closure_crypto import sha256_bytes

LOCAL_ONLY = "LOCAL_INTEGRATION_ONLY"
EVIDENCE_KIND = "integration"  # never "live" or "independent"
RECORDED = "RECORDED"
REJECTED = "REJECTED"
ACTIONS = ("grant", "deny", "withdraw", "status")

_DELIMITERS = ("|", "\n", "\r")


def _is_uint(value):
    return type(value) is int and value >= 0


def _is_field(value):
    """Non-empty, stripped, delimiter-free: safe as a ledger field."""
    return type(value) is str and bool(value) \
        and value == value.strip() \
        and not any(delim in value for delim in _DELIMITERS)


@dataclass(frozen=True)
class AuthenticatedIdentity:
    """Verifier output only. ``subject`` is the consent subject the
    verifier authenticated; ``method`` names how (e.g. "session");
    ``expires_at`` optionally bounds the authentication itself."""
    subject: str
    method: str
    expires_at: object = None


@dataclass(frozen=True)
class ConsentApiResult:
    outcome: str            # RECORDED / ALLOWED / DENIED / REJECTED
    action: str
    status_code: int        # for the hosting UI/API layer
    subject: object = None  # verified subject, None if unauthenticated
    scope: object = None
    expires_at: object = None
    latest_event_kind: object = None
    state_digest: object = None  # digest of ledger state, not a signature
    reasons: tuple = ()
    evidence_kind: str = EVIDENCE_KIND
    steps_closed: int = 0
    gates_closed: int = 0

    @property
    def recorded(self):
        return self.outcome == RECORDED

    @property
    def allowed(self):
        return self.outcome == ALLOWED

    def as_dict(self):
        """JSON-able view for a UI/API response body. Carries no
        credential and no ledger state bytes."""
        return {
            "outcome": self.outcome,
            "action": self.action,
            "status_code": self.status_code,
            "subject": self.subject,
            "scope": self.scope,
            "expires_at": self.expires_at,
            "latest_event_kind": self.latest_event_kind,
            "state_digest": self.state_digest,
            "reasons": list(self.reasons),
            "evidence_kind": self.evidence_kind,
            "steps_closed": self.steps_closed,
            "gates_closed": self.gates_closed,
        }


class ConsentApi:
    """Fail-closed consent adapter over a DurableConsentLedger.

    ``identity_verifier`` is mandatory and must be callable; passing
    None, a subject label, or any non-callable raises ValueError so
    the module cannot be constructed in an unauthenticated mode.
    """

    def __init__(self, identity_verifier, ledger=None, clock=None,
                 persist=None, max_grant_seconds=None):
        if not callable(identity_verifier):
            raise ValueError(
                "identity_verifier callable required; consent cannot "
                "be recorded from a caller-supplied label")
        if ledger is None:
            ledger = DurableConsentLedger()
        if type(ledger) is not DurableConsentLedger:
            raise ValueError("DurableConsentLedger required")
        if clock is None:
            clock = lambda: int(time.time())  # noqa: E731
        if not callable(clock):
            raise ValueError("clock must be callable")
        if persist is not None and not callable(persist):
            raise ValueError("persist must be callable or None")
        if max_grant_seconds is not None and (
                not _is_uint(max_grant_seconds)
                or max_grant_seconds == 0):
            raise ValueError(
                "max_grant_seconds must be a positive int or None")
        self._verify = identity_verifier
        self._ledger = ledger
        self._clock = clock
        self._persist = persist
        self._max_grant_seconds = max_grant_seconds
        self._lock = threading.Lock()

    @classmethod
    def from_state(cls, state_bytes, identity_verifier, **kwargs):
        """Restore from persisted ledger state. Tampered or
        semantically impossible state is refused by the ledger
        decoder; a stale-but-valid snapshot is NOT detected here
        (no external anchor -- OPEN-G2 / amendment A5)."""
        max_future_jump = kwargs.pop("max_future_jump", None)
        if max_future_jump is None:
            ledger = DurableConsentLedger.decode_state(state_bytes)
        else:
            ledger = DurableConsentLedger.decode_state(
                state_bytes, max_future_jump=max_future_jump)
        return cls(identity_verifier, ledger=ledger, **kwargs)

    def state_bytes(self):
        """Encoded ledger state for atomic caller persistence."""
        with self._lock:
            return self._ledger.encode_state()

    # -- request entry points -------------------------------------

    def grant(self, credential, scope, expires_at,
              claimed_subject=None):
        return self._handle("grant", credential, scope,
                            expires_at, claimed_subject)

    def deny(self, credential, scope, claimed_subject=None):
        return self._handle("deny", credential, scope,
                            None, claimed_subject)

    def withdraw(self, credential, scope, claimed_subject=None):
        return self._handle("withdraw", credential, scope,
                            None, claimed_subject)

    def status(self, credential, scope, claimed_subject=None):
        return self._handle("status", credential, scope,
                            None, claimed_subject)

    def handle(self, action, credential, scope, expires_at=None,
               claimed_subject=None):
        if action not in ACTIONS:
            return ConsentApiResult(
                REJECTED, str(action), 400,
                reasons=("unknown consent action",))
        return self._handle(action, credential, scope,
                            expires_at, claimed_subject)

    def handle_request(self, request):
        """Dict-in/dict-out adapter for a UI/API handler. Expected
        keys: action, credential, scope, and for grant expires_at;
        claimed_subject is accepted only to be checked against the
        verified identity, never trusted."""
        if type(request) is not dict:
            return ConsentApiResult(
                REJECTED, "unknown", 400,
                reasons=("request object required",)).as_dict()
        return self.handle(
            request.get("action"), request.get("credential"),
            request.get("scope"), request.get("expires_at"),
            request.get("claimed_subject")).as_dict()

    # -- internals -------------------------------------------------

    def _reject(self, action, status_code, reason, subject=None,
                scope=None):
        return ConsentApiResult(
            REJECTED, action, status_code, subject=subject,
            scope=scope, reasons=(reason,))

    def _now(self):
        try:
            now = self._clock()
        except Exception:
            return None
        return now if _is_uint(now) else None

    def _authenticate(self, credential, claimed_subject, now):
        """Return (identity, None) or (None, reason). Fail-closed on
        every path; the subject comes only from the verifier."""
        if credential is None or credential == "" \
                or credential == b"":
            return None, "unauthenticated: no credential"
        if type(credential) is AuthenticatedIdentity:
            return None, ("unauthenticated: identity label presented "
                          "by caller is not authentication")
        try:
            identity = self._verify(credential)
        except Exception:
            return None, "unauthenticated: identity verification failed"
        if type(identity) is not AuthenticatedIdentity:
            return None, ("unauthenticated: verifier did not return "
                          "an authenticated identity")
        if not _is_field(identity.subject) \
                or not _is_field(identity.method):
            return None, "unauthenticated: identity incomplete"
        if identity.expires_at is not None and (
                not _is_uint(identity.expires_at)
                or now >= identity.expires_at):
            return None, "unauthenticated: identity expired"
        if claimed_subject is not None \
                and claimed_subject != identity.subject:
            return None, ("claimed subject does not match "
                          "authenticated subject")
        return identity, None

    def _latest(self, subject, scope, now):
        latest, latest_key = None, None
        for index, event in enumerate(self._ledger.events):
            if event.subject != subject or event.scope != scope:
                continue
            if not _is_uint(event.at) or event.at > now:
                continue
            key = (event.at, index)
            if latest_key is None or key > latest_key:
                latest, latest_key = event, key
        return latest

    def _persist_or_rollback(self, snapshot):
        """Persist current state; on failure restore the snapshot so
        an unpersisted consent change is never reported as done."""
        if self._persist is None:
            return True
        try:
            self._persist(self._ledger.encode_state())
        except Exception:
            self._ledger = DurableConsentLedger.decode_state(
                snapshot,
                max_future_jump=self._ledger.max_future_jump)
            return False
        return True

    def _handle(self, action, credential, scope, expires_at,
                claimed_subject):
        with self._lock:
            now = self._now()
            if now is None:
                return self._reject(
                    action, 500, "clock unavailable; failing closed")
            identity, problem = self._authenticate(
                credential, claimed_subject, now)
            if identity is None:
                return self._reject(action, 401, problem)
            subject = identity.subject
            if not _is_field(scope):
                return self._reject(
                    action, 400,
                    "scope required, without separators or newlines",
                    subject=subject)
            if action == "grant":
                if not _is_uint(expires_at) or expires_at <= now:
                    return self._reject(
                        action, 400,
                        "grant requires a finite expires_at after now",
                        subject=subject, scope=scope)
                if self._max_grant_seconds is not None and \
                        expires_at - now > self._max_grant_seconds:
                    return self._reject(
                        action, 400,
                        "grant lifetime exceeds policy maximum",
                        subject=subject, scope=scope)
            elif expires_at is not None:
                return self._reject(
                    action, 400, "only grants carry expiry",
                    subject=subject, scope=scope)
            try:
                snapshot = self._ledger.encode_state()
            except Exception:
                return self._reject(
                    action, 500,
                    "consent state invalid; failing closed",
                    subject=subject, scope=scope)
            if action == "status":
                try:
                    decision = self._ledger.current(subject, scope, now)
                except ValueError as exc:
                    self._ledger = DurableConsentLedger.decode_state(
                        snapshot,
                        max_future_jump=self._ledger.max_future_jump)
                    return self._reject(
                        action, 409,
                        "consent status refused: " + str(exc),
                        subject=subject, scope=scope)
                if not self._persist_or_rollback(snapshot):
                    return ConsentApiResult(
                        DENIED, action, 500, subject=subject,
                        scope=scope,
                        reasons=("persistence failed; status "
                                 "denied fail-closed",))
                latest = self._latest(subject, scope, now)
                return ConsentApiResult(
                    decision.outcome, action, 200, subject=subject,
                    scope=scope,
                    expires_at=(latest.expires_at
                                if latest is not None
                                and latest.kind == "grant" else None),
                    latest_event_kind=(latest.kind
                                       if latest is not None
                                       else None),
                    state_digest=sha256_bytes(
                        "consent-api-state",
                        self._ledger.encode_state()),
                    reasons=decision.reasons)
            event = ConsentEvent(
                action, subject, scope, now,
                expires_at=expires_at if action == "grant" else None)
            try:
                self._ledger.record(event)
            except ValueError as exc:
                # Ledger refused (rollback / future jump / invalid):
                # restore the snapshot so a partially advanced fence
                # is never kept for an unrecorded event.
                self._ledger = DurableConsentLedger.decode_state(
                    snapshot,
                    max_future_jump=self._ledger.max_future_jump)
                return self._reject(
                    action, 409, "consent event refused: " + str(exc),
                    subject=subject, scope=scope)
            if not self._persist_or_rollback(snapshot):
                return self._reject(
                    action, 500,
                    "persistence failed; consent not recorded",
                    subject=subject, scope=scope)
            return ConsentApiResult(
                RECORDED, action, 200, subject=subject, scope=scope,
                expires_at=expires_at if action == "grant" else None,
                latest_event_kind=action,
                state_digest=sha256_bytes(
                    "consent-api-state",
                    self._ledger.encode_state()),
                reasons=("consent " + action + " recorded for "
                         "authenticated subject",))
