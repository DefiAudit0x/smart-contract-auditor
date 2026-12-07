"""Immutable LBS-only acceptance ledger; no application or filesystem writes.

The caller durably stores returned snapshots and independently anchors heads.
Loading requires that anchor, detecting deletion, reordering and truncation.
The host authenticates verifier roots and withdrawal authority before install.
"""
from dataclasses import dataclass
import json
from . import evidence as e
from .verifier import Verification, encode_record, decode_record

REGISTRY_VERSION = 'lbs-registry-v1'
ACCEPTANCE_LIST_VERSION = 'lbs-acceptance-list-v1'


@dataclass(frozen=True, kw_only=True)
class RegistryEvent(e.Record):
    registry_id: str
    acceptance_list_id: str
    sequence: int
    previous_ref: str | None
    kind: str
    decision: Verification
    target_ref: str | None
    authority_ref: str
    reason_ref: str
    occurred_at: int
    revocation_status: str

    def validate(self):
        if not self.registry_id.startswith('lbs:') or not self.acceptance_list_id.startswith('lbs:'):
            raise ValueError('separate LBS identities required')
        if self.sequence < 0 or self.kind not in ('evaluation', 'withdrawal'):
            raise ValueError('unknown registry event')
        if (self.kind == 'withdrawal') != (self.target_ref is not None):
            raise ValueError('withdrawal must retain its original entry')
        if self.revocation_status not in ('effective', 'revoked', 'expired'):
            raise ValueError('unknown revocation state')
        if self.kind == 'evaluation' and self.revocation_status != 'effective':
            raise ValueError('withdraw by appending an event')

    @property
    def status(self):
        self.verify_integrity()
        return 'WITHDRAWN' if self.kind == 'withdrawal' else self.decision.status


@dataclass(frozen=True, kw_only=True)
class LBSRegistry(e.Record):
    registry_version: str
    acceptance_list_version: str
    registry_id: str
    acceptance_list_id: str
    authority_ref: str
    trusted_verification_refs: tuple[str, ...]
    events: tuple[RegistryEvent, ...]

    def validate(self):
        if (self.registry_version != REGISTRY_VERSION or
                self.acceptance_list_version != ACCEPTANCE_LIST_VERSION or
                not self.registry_id.startswith('lbs:') or not self.acceptance_list_id.startswith('lbs:')):
            raise ValueError('unknown or foreign registry namespace/version')
        for ref in self.trusted_verification_refs:
            e.require_ref(ref)
        previous, entries, withdrawn, last_time = None, {}, set(), -1
        for i, event in enumerate(self.events):
            if (event.registry_id != self.registry_id or event.acceptance_list_id != self.acceptance_list_id or
                    event.authority_ref != self.authority_ref or event.sequence != i or
                    event.previous_ref != previous or event.occurred_at < last_time or
                    event.decision.integrity_digest not in self.trusted_verification_refs):
                raise ValueError('registry chain/authority/verifier-root conflict')
            if event.kind == 'evaluation':
                if any(old.decision.integrity_digest == event.decision.integrity_digest
                       for old in entries.values()):
                    raise ValueError('evaluation already recorded')
                if any((entries[ref].decision.qualification_ref, entries[ref].decision.run_ref,
                        entries[ref].decision.variant) == (event.decision.qualification_ref,
                        event.decision.run_ref, event.decision.variant) for ref in withdrawn):
                    raise ValueError('withdrawn basis requires new qualification')
                if not event.decision.evaluated_at <= event.occurred_at < event.decision.expires_at:
                    raise ValueError('expired/not-yet-effective evaluation')
                entries[event.integrity_digest] = event
            else:
                target = entries.get(event.target_ref)
                if target is None or event.target_ref in withdrawn or target.decision != event.decision:
                    raise ValueError('withdrawal must bind one original evaluation')
                withdrawn.add(event.target_ref)
            previous, last_time = event.integrity_digest, event.occurred_at

    @property
    def head(self):
        self.verify_integrity()
        return self.integrity_digest

    def _append(self, **values):
        from dataclasses import replace
        self.verify_integrity()
        event = RegistryEvent(registry_id=self.registry_id, acceptance_list_id=self.acceptance_list_id,
            sequence=len(self.events), previous_ref=self.events[-1].integrity_digest if self.events else None,
            authority_ref=self.authority_ref, **values)
        return replace(self, events=(*self.events, event))

    def record(self, decision, *, occurred_at, reason_ref):
        if type(decision) is not Verification:
            raise ValueError('independent LBS verification required')
        return self._append(kind='evaluation', decision=decision, target_ref=None,
                            occurred_at=occurred_at, reason_ref=reason_ref, revocation_status='effective')

    def withdraw(self, target_ref, *, occurred_at, reason_ref, revocation_status):
        if revocation_status not in ('revoked', 'expired'):
            raise ValueError('explicit revocation or expiry required')
        target = next((event for event in self.events if event.integrity_digest == target_ref), None)
        if target is None or target.kind != 'evaluation':
            raise ValueError('unknown evaluation entry')
        return self._append(kind='withdrawal', decision=target.decision, target_ref=target_ref,
            occurred_at=occurred_at, reason_ref=reason_ref, revocation_status=revocation_status)

    def accepted(self, *, standard, policy_digest, qualification_ref, run_ref, variant, now):
        self.verify_integrity()
        if standard != e.STANDARD or policy_digest != e.POLICY_DIGEST:
            return False
        for ref in (qualification_ref, run_ref):
            e.require_ref(ref)
        withdrawn = {v.target_ref for v in self.events if v.kind == 'withdrawal'}
        return any(v.kind == 'evaluation' and v.integrity_digest not in withdrawn and
            v.occurred_at <= now < v.decision.expires_at and v.status == 'LBS_ACCEPTED' and
            (v.decision.qualification_ref, v.decision.run_ref, v.decision.variant) ==
            (qualification_ref, run_ref, variant) for v in self.events)

    def to_bytes(self):
        self.verify_integrity()
        from dataclasses import fields
        values = {f.name: getattr(self, f.name) for f in fields(self) if f.name != 'events'}
        values['events'] = []
        for event in self.events:
            item = {f.name: getattr(event, f.name) for f in fields(event) if f.name != 'decision'}
            item['decision'] = encode_record(event.decision, purpose='acceptance').decode('utf-8')
            values['events'].append(item)
        return json.dumps({'namespace': 'lbs', 'codec': REGISTRY_VERSION, 'registry': values},
                          sort_keys=True, separators=(',', ':')).encode('utf-8')

    @classmethod
    def from_bytes(cls, payload, *, expected_head, expected_registry_id,
                   expected_acceptance_list_id, expected_authority_ref, trusted_verification_refs):
        from dataclasses import fields
        e.require_ref(expected_head)
        obj = e.decode_json(payload)
        if set(obj) != {'namespace', 'codec', 'registry'} or obj['namespace'] != 'lbs' or obj['codec'] != REGISTRY_VERSION:
            raise ValueError('foreign registry codec')
        values = dict(obj['registry'])
        if set(values) != {f.name for f in fields(cls)}:
            raise ValueError('missing or unknown registry field')
        stored = values.pop('integrity_digest')
        events = []
        for item in values.pop('events'):
            item = dict(item)
            if set(item) != {f.name for f in fields(RegistryEvent)}:
                raise ValueError('missing or unknown registry event field')
            seal = item.pop('integrity_digest')
            item['decision'] = decode_record(item['decision'].encode('utf-8'), purpose='acceptance')
            event = RegistryEvent(**item)
            if event.integrity_digest != seal:
                raise ValueError('event digest mismatch')
            events.append(event)
        values['events'] = tuple(events)
        values['trusted_verification_refs'] = tuple(values['trusted_verification_refs'])
        result = cls(**values)
        if (result.integrity_digest != stored or stored != expected_head or
                result.registry_id != expected_registry_id or
                result.acceptance_list_id != expected_acceptance_list_id or
                result.authority_ref != expected_authority_ref or
                result.trusted_verification_refs != trusted_verification_refs):
            raise ValueError('registry integrity/anchor/authority mismatch')
        return result
