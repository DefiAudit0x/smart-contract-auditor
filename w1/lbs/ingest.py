"""Authenticated offline event ingestion; no identity inferred from a locator.

HMAC keys and issuer roots are supplied by the trusted host, never an event.
Keys must remain private. Authentication covers every event field and position.
"""
from dataclasses import fields, replace
import hashlib
import hmac
from . import evidence as e
from .qualification import QualificationRecord
from .revocation import IssuerAuthority, RevocationEvent, RevocationLog
from .store import _dump


def authentication_tag(event, *, key):
    if type(event) is not RevocationEvent or type(key) is not bytes or len(key) < 32:
        raise ValueError('explicit event and private authentication key required')
    event.verify_integrity()
    body = {f.name: getattr(event, f.name) for f in fields(event)
            if f.name not in ('integrity_digest', 'authentication_tag')}
    return hmac.new(key, _dump(body), hashlib.sha256).hexdigest()


def authenticate(event, *, authorities, keys):
    authority = authorities.get(event.issuer_id)
    if type(authority) is not IssuerAuthority:
        raise ValueError('unknown authenticated issuer')
    authority.verify_integrity()
    key = keys.get(event.issuer_id)
    if not hmac.compare_digest(authentication_tag(event, key=key), event.authentication_tag):
        raise ValueError('unauthenticated event')
    return authority


def load_log(records, *, log_id, authorities, keys):
    events = []
    qualifications = {q.qualification_id: q for _, q in records if type(q) is QualificationRecord}
    for _, record in records:
        if type(record) is RevocationEvent:
            if record.log_id != log_id:
                raise ValueError('foreign revocation log')
            authority = authenticate(record, authorities=authorities, keys=keys)
            q = qualifications.get(record.qualification_id)
            if (q is None or q.issuer_id != record.issuer_id or
                    q.qualification_ref != record.qualification_ref or
                    q.integrity_digest not in authority.qualified_record_refs):
                raise ValueError('unknown qualification/issuer binding')
            events.append(record)
    return RevocationLog(log_id=log_id, events=tuple(events))


def ingest(*, store, event, identity, expected_previous_ref, expected_store_head,
           authorities, keys, now):
    if type(event) is not RevocationEvent:
        raise ValueError('explicit authenticated event required')
    with store.transaction() as tx:
        records, head = tx.load()
        log = load_log(records, log_id=event.log_id, authorities=authorities, keys=keys)
        authority = authenticate(event, authorities=authorities, keys=keys)
        q = next((q for _, q in records if type(q) is QualificationRecord and
                  q.qualification_id == event.qualification_id), None)
        if (q is None or q.issuer_id != event.issuer_id or q.qualification_ref != event.qualification_ref or
                q.integrity_digest not in authority.qualified_record_refs or authority.revoked or
                not authority.effective_from <= now < authority.expires_at or
                not authority.effective_from <= event.effective_at <= now or
                head != expected_store_head or log.head != expected_previous_ref or
                event.previous_ref != expected_previous_ref or event.sequence != len(log.events)):
            raise ValueError('unknown qualification, ineffective authority or stale event position')
        replace(log, events=(*log.events, event)).verify_integrity()
        return tx.append(event, identity=identity, expected_head=head)
