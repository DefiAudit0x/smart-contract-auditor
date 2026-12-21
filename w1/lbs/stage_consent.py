"""Serialized per-stage owner elections layered on Phase 2 Disclosure.

No UI, principal, ConsentAuthority schema, provider cancellation, or live worker
control is invented. Required owner/disclosure/outcome ports authenticate original
external evidence; all checks require literal True. Already completed work is
never rewritten.

Emergency-stop contract: recording a stop requires owner authority only and is
never blocked by external enforcement availability (fail closed). The stop
record states REQUIRED control state, not accomplished external actions; the
outcome stays indeterminate unless authenticated evidence confirms it. Within
the processing-gate facade, enforcement is explicit: every gate boundary and
invocation consumption refuses a stopped/ended Run, so pending work cannot
advance, model access through the facade is blocked, and no new permits issue.
Termination of an already in-flight external worker and lease revocation
outside the facade remain a deployment residual, not claimed as implemented.

Consent time fence (G2 slice): one in-process MonotonicClockGuard per
StageConsent instance. decide() uses producer semantics (mark advances only
after the decision event is durably appended); current() uses gate semantics
(a valid nondecreasing sample advances the mark even when consent is then
missing/denied/expired, so an expired grant cannot be revived by rolling
``now`` back inside this process). end()/emergency_stop() are never blocked
by the fence: recording a stop stays fail-closed regardless of clock state.
Limits: the fence does not prove a trusted clock, does not coordinate other
processes/instances, does not survive restart (a fresh instance starts
empty; durable history still rejects event time reversal), and a far-future
sample can poison the mark. Consent authority/schema/UI remain OPEN-G2.
"""
import hashlib
from . import canonical as c, consent
from .provenance import MonotonicClockGuard
from .rolekeys import require

DIMENSIONS = ('source-submission-scope', 'limited-assurance-profile')
OUTCOMES = ('confirmed cancelled', 'confirmed completed', 'indeterminate')


class StageConsent:
    def __init__(self, log, run, scope, terms, *, profile, owner, disclosures, outcomes):
        self.log, self.run, self.scope, self.terms = log, run, scope, terms
        self.profile, self.owner, self.disclosures, self.outcomes = profile, owner, disclosures, outcomes
        self.r = c.decode_value(c.Run, run.core['payload'])
        self.s = c.decode_value(c.Scope, scope.core['payload'])
        self.t = c.decode_value(c.PreworkTerms, terms.core['payload'])
        if self.r.scope_ref != scope.ref or self.s.prework_ref != terms.ref or self.r.stage_roster != tuple(p.stage_id for p in self.s.plans):
            raise ValueError('Run/scope/terms/stage closure mismatch')
        self._clock = MonotonicClockGuard()

    def history(self, action=None):
        return tuple((r, b) for r, b in self.log.events(action)
            if b.get('run') == c.primitive(self.run.ref))

    def _base(self, stage, scope, profile, phase):
        if stage not in self.r.stage_roster or scope != self.scope.ref or profile != self.profile:
            raise ValueError('stage/scope/profile change requires NEW Run')
        if phase not in ('work', 'release'):
            raise ValueError('separate work/release phase required')
        return dict(run=c.primitive(self.run.ref), identity=c.primitive(c.RunIdentity(
            registration_authority=self.r.registration_authority, run_id=self.r.run_id)),
            stage=stage, scope=c.primitive(scope), profile=profile, phase=phase,
            terms=c.primitive(self.terms.ref), limitations=hashlib.sha256(self.t.limitations.encode()).hexdigest())

    def stopped(self):
        if self.log.store.db.execute('SELECT 1 FROM stage3d_stops WHERE run=?',
                (c.canonical_json(self.run.ref),)).fetchone():
            return True
        return bool(self.history('emergency-stop') or self.history('run-end'))

    def require_running(self):
        if self.stopped():
            raise ValueError('stopped/ended Run')

    def decide(self, *, stage, scope, profile, phase, decision, disclosure, actor, expires_at, now,
               dimensions=DIMENSIONS, withdrawal_of=None):
        with self.log.serialized():
            b = self._base(stage, scope, profile, phase)
            if decision not in ('grant', 'deny', 'withdraw') or tuple(dimensions) != DIMENSIONS:
                raise ValueError('explicit scope AND profile election required')
            if self.stopped():
                raise ValueError('stopped/ended Run')
            if type(disclosure) is not consent.Disclosure or disclosure.phase != phase:
                raise ValueError('Phase 2 exact work/release Disclosure required')
            disclosure.verify_integrity()
            require(self.disclosures.validate(disclosure, self.run, self.scope, self.terms, profile, now),
                'exact authenticated disclosure/limitations bridge')
            require(self.owner.authorize(self.log.context, actor, self.run.ref, decision), 'owner stage consent scope')
            c.uint(expires_at); c.uint(now)
            if not now < expires_at:
                raise ValueError('consent expiry')
            if decision == 'withdraw':
                matches = [(r, p) for r, p in self.history('stage-consent') if r.ref == withdrawal_of]
                if len(matches) != 1 or matches[0][1]['decision'] != 'grant' or any(matches[0][1][k] != v for k, v in b.items()):
                    raise ValueError('withdrawal must name exact prior grant')
            elif withdrawal_of is not None:
                raise ValueError('withdrawal reference only for withdrawal')
            b.update(decision=decision, dimensions=list(dimensions), actor=actor, expires_at=expires_at,
                disclosure=disclosure.integrity_digest, withdrawal_of=c.primitive(withdrawal_of))
            with self._clock.transaction(now):
                return self.log.append('stage-consent', b, now=now, expected_head=self.log.replay()[0])

    def current(self, *, stage, scope, profile, phase, now):
        with self.log.serialized():
            base = self._base(stage, scope, profile, phase)
            if self.stopped():
                raise ValueError('stopped/ended Run')
            self._clock.sample(now)
            matches = [(r, b) for r, b in self.history('stage-consent')
                if all(b.get(k) == v for k, v in base.items())]
            if not matches:
                raise ValueError('missing stage consent')
            record, b = matches[-1]
            if b['decision'] != 'grant' or not record.core['occurred_at'] <= now < b['expires_at']:
                raise ValueError('denied/withdrawn/expired consent')
            require(self.owner.authorize(self.log._context(record), b['actor'], self.run.ref, 'current'),
                'current owner consent authority')
            return record.ref

    def before_admission(self, *, now):
        return tuple(self.current(stage=s, scope=self.scope.ref, profile=self.profile, phase='work', now=now)
            for s in self.r.stage_roster)

    def end(self, *, actor, now):
        with self.log.serialized():
            require(self.owner.authorize(self.log.context, actor, self.run.ref, 'run-end'), 'owner Run end')
            return self.log.append('run-end', dict(run=c.primitive(self.run.ref), actor=actor), now=now,
                expected_head=self.log.replay()[0])

    def emergency_stop(self, *, actor, now, outcome='indeterminate', evidence=None):
        with self.log.serialized():
            require(self.owner.authorize(self.log.context, actor, self.run.ref, 'stop'), 'owner emergency authority')
            # The durable local stop precedes all fallible outcome/history/anchor
            # work. Optional evidence can fail without permitting further work.
            self.log.store.db.execute('INSERT OR IGNORE INTO stage3d_stops VALUES(?)',
                (c.canonical_json(self.run.ref),))
            if outcome not in OUTCOMES:
                raise ValueError('truthful stop outcome required')
            if outcome != 'indeterminate':
                require(self.outcomes.confirm(self.run.ref, outcome, evidence, now), 'attributable provider stop outcome evidence')
            # Required control state, truthfully recorded: these name what the
            # stop demands, not external actions already accomplished.
            b = dict(run=c.primitive(self.run.ref), actor=actor, pending_cancel_required=True,
                worker_lease_revoke_required=True, model_access_block_required=True,
                inflight_stop_requested=True, outcome=outcome, evidence=c.primitive(evidence))
            return self.log.append('emergency-stop', b, now=now, expected_head=self.log.replay()[0])

    def fresh_retry(self, authorization):
        used = [b for _, b in self.history('gate-permit') if b.get('boundary') == 'dispatch']
        if any(b.get('consent') == c.primitive(authorization) for b in used):
            raise ValueError('retry requires FRESH signed authorization')
