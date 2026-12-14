"""Synchronous second anchor. Caller holds the EventLog store lock throughout."""
import logging

from . import b2_binding as b2
from .anchor_remote import RemoteAnchor


class AnchorUnavailable(RuntimeError):
    """Do not turn an infrastructure failure into a signed gate refusal."""


class ServiceAnchor:
    def __init__(self, credentials_path):
        self.config = b2.B2Config('B2', 'defiaudit-lbs-anchors', credentials_path)
        self.failed = False

    def check(self):
        if self.failed:
            raise AnchorUnavailable('B2 anchor unavailable, restart reconciliation required')

    def _fail(self):
        self.failed = True
        logging.getLogger(__name__).error('B2 anchor failed, writer blocked pending startup reconciliation')
        raise AnchorUnavailable('B2 anchor failed [REDACTED]') from None

    def reconcile(self, base, head, history):
        self.check()
        try:
            prefix, objects = RemoteAnchor.publication(base, (r for r, _ in history))
            store = b2.B2Store(b2.B2Native(self.config))
            plan = b2.ReconcilePlan(store, objects, prefix)
            # Only a contiguous prefix can result from interrupted publication.
            # Never fill a hole behind a later object, even with valid local bytes.
            missing = False
            for entry in plan.entries:
                if entry['status'] == 'missing':
                    missing = True
                elif missing or entry['status'] != 'identical':
                    raise ValueError('remote history divergence')
            writes = plan.execute()
            remote = RemoteAnchor(store, initial_heads={base.issuer_namespace: base})
            if remote.current_head(base.issuer_namespace) != (len(history), head):
                raise ValueError('remote head mismatch')
            self.store, self.remote = store, remote
            logging.getLogger(__name__).info('B2 anchor reconciled, %d objects written', writes)
        except Exception:
            self._fail()

    def persist(self, record):
        self.check()
        try:
            # Reopen the protected file and authorize for each write. No stale
            # token or cached credentials after rotation or permission changes.
            self.store.api = b2.B2Native(self.config)
            if (self.remote.persist(record) is not True or self.remote.current_head(record.ref.issuer_namespace)
                    != (record.core['sequence'], record.ref)):
                raise ValueError('remote confirmation failed')
        except Exception:
            self._fail()
