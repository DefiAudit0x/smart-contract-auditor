"""Persistent local LBS instance assembly; deny-by-default, no authority.

This installs a genuinely running, loopback-only LocalService process with
durable main/anchor stores and restart continuity. It is a LOCAL INSTANCE
only: no owner consent, admission, qualification or operational acceptance
is provisioned or claimed, every authority port denies, and no gate permit
can be issued. Q6 remains GATE FAIL until real authority provisioning and
independent review say otherwise.

Run: ``python3 -m w1.lbs.service --factory w1.lbs.instance:factory``
with ``LBS_INSTANCE_DIR`` pointing at a provisioned instance directory
(see w1.lbs.provision_instance). The same-host anchor store and the
protected bundle file are NOT independent storage.
"""
from dataclasses import dataclass, field
import fcntl
import hashlib
import json
import logging
import os
from pathlib import Path
import stat
import time

from . import canonical as c, ed25519 as ed, rolekeys as rk
from .anchor_process import AnchorProcess
from .probes import EndpointProbes
from .receiver import ReceiverStore
from .service import LocalService, ServiceConfig
from .endpoint import destination

PROFILE = 'lbs-local-instance'
BUNDLE_VERSION = 'lbs-local-instance/v1'
POLICY_TEXT = (
    'lbs-local-instance policy v1: deny-by-default local instance; '
    'no owner consent, admission, qualification or operational acceptance; '
    'grants authorize only this instance ledger record types '
    'ProcessingEvent and IDAllocation for its own namespace.'
)
POLICY_DIGEST = hashlib.sha256(POLICY_TEXT.encode()).hexdigest()
LEDGER_RECORD_TYPES = ('ProcessingEvent', 'IDAllocation')


def _protected(path, *, key=False):
    """Owner-owned regular 0600 file, no symlinks, bounded size."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_uid != os.geteuid()):
                raise ValueError('permissions')
            data = stream.read(33 if key else 1048577)
            if (key and len(data) != 32) or (not key and len(data) > 1048576):
                raise ValueError('size')
            return data
    except (OSError, ValueError):
        raise ValueError('owner-owned regular 0600 protected file required') from None


def _protected_dir(path):
    info = os.lstat(path)
    if (not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700
            or info.st_uid != os.geteuid()):
        raise ValueError('owner-owned 0700 instance directory required')


class _Deny:
    """Every authority port denies; nothing is granted by this instance."""

    def authorize(self, *args):
        return False

    def confirm_reconciliation(self, *args):
        return False

    def validate(self, *args):
        return False

    def confirm(self, *args):
        return False

    def verify(self, *args, **kwargs):
        raise ValueError('local instance: no verifier authority provisioned')

    def read(self, *args):
        raise ValueError('local instance: no verifier authority provisioned')

    def resolve(self, *args):
        raise ValueError('local instance: no verifier authority provisioned')

    def receive(self, *args, **kwargs):
        raise ValueError('local instance: no receiver authority provisioned')

    def bind_processing(self, consents):
        # This port cannot receive or expose a pin; binding grants no authority.
        self.processing = consents

    def lookup(self, *args, **kwargs):
        raise ValueError('local instance: no ticket authority provisioned')


class _Grants:
    """Authorize only this instance's own ledger records, nothing else."""

    def __init__(self, namespace, role_key_id):
        self.namespace = namespace
        self.role_key_id = role_key_id

    def creation_time(self, core):
        created = core.get('occurred_at')
        if created is None:
            raise ValueError('local instance grants require occurred_at')
        return created

    def authorize(self, ctx, core, created, now, archival):
        return (ctx.issuer_namespace == self.namespace
                and ctx.role_key_id == self.role_key_id
                and core.get('issuer_namespace') == self.namespace
                and core.get('role_key_id') == self.role_key_id
                and core.get('record_type') in LEDGER_RECORD_TYPES)


class _BundleHistoryAnchors:
    """Role history is anchored only by exact bundle membership.

    This is not independent storage: new role events cannot be persisted
    at runtime (persist/allocated_event deny), so rotation or revocation
    requires explicit owner reprovisioning.
    """

    def __init__(self, records):
        self.records = tuple(records)

    def persist(self, record):
        return False

    def confirm(self, record):
        return record in self.records

    def confirm_history(self, records):
        return tuple(records) == self.records

    def allocated_event(self, record):
        return False


@dataclass(repr=False)
class Instance:
    service: LocalService
    _store: ReceiverStore = field(repr=False)
    _anchor: AnchorProcess = field(repr=False)

    def close(self):
        try:
            self._store.close()
        finally:
            self._anchor.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def _record(envelope):
    if type(envelope) is not dict:
        raise ValueError('bundle record envelope required')
    return c.SignedRecord(c.canonical_json(envelope))


class _InstanceStore(ReceiverStore):
    """Exclude a second factory even during startup before HTTP bind."""
    def __init__(self, root, anchor):
        self._directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(self._directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            super().__init__(str(root / 'main.sqlite'), anchor)
        except BaseException:
            os.close(self._directory)
            raise

    def close(self):
        try:
            super().close()
        finally:
            if self._directory is not None:
                os.close(self._directory)
                self._directory = None


def assemble_instance(instance_dir, *, clock=None, b2_credentials_path=None):
    """Assemble the persistent local instance or fail closed."""
    if clock is None:
        clock = lambda: int(time.time())  # noqa: E731 - uint seconds clock
    root = Path(instance_dir).resolve()
    _protected_dir(root)
    try:
        bundle = json.loads(_protected(root / 'bundle.json'))
        if set(bundle) != {'version', 'profile', 'service', 'context',
                           'root_public_key', 'root_fingerprint', 'policy_digest',
                           'role_history', 'run', 'scope', 'terms',
                           'initial_heads', 'ollama'}:
            raise ValueError('bundle fields')
        if bundle['version'] != BUNDLE_VERSION or bundle['profile'] != PROFILE:
            raise ValueError('bundle version/profile')
        if bundle['policy_digest'] != POLICY_DIGEST:
            raise ValueError('bundle policy digest')
        service_settings = dict(bundle['service'])
        service_settings['stages'] = tuple(service_settings['stages'])
        if 'model_port' in service_settings:
            # Pre-#82 bundles named this setting model_port. Accept it
            # only when it agrees with the pinned Ollama port.
            model_port = service_settings.pop('model_port')
            if type(model_port) is not int or model_port != bundle['ollama']['port']:
                raise ValueError('legacy model_port mismatch')
        if 'ollama_port' not in service_settings:
            # Pre-#82 bundles pinned the Ollama port only in
            # bundle['ollama']; derive it so an installed instance can
            # upgrade in place. The exact pin checks below still require
            # listener, process and namespace to match this port.
            service_settings['ollama_port'] = bundle['ollama']['port']
        config = ServiceConfig(**service_settings)
        if config.host != '127.0.0.1':
            raise ValueError('loopback bind required')
        context = c.decode_value(c.SigningContext, bundle['context'])
        if context.policy_digest != POLICY_DIGEST:
            raise ValueError('context policy digest')
        bases = {ns: c.decode_value(c.SealRef, ref)
                 for ns, ref in bundle['initial_heads'].items()}
        if set(bases) != {context.issuer_namespace}:
            raise ValueError('initial head namespace')
        history_records = tuple(_record(env) for env in bundle['role_history'])
        run = _record(bundle['run'])
        scope = _record(bundle['scope'])
        terms = _record(bundle['terms'])
        ollama = bundle['ollama']
        if set(ollama) != {'pid', 'port', 'process_pin', 'namespace_pin'}:
            raise ValueError('ollama pins')
        if (type(ollama['port']) is not int or ollama['port'] != config.ollama_port
                or config.listener != 'tcp:' + destination(config.ollama_port)
                or config.process != ollama['process_pin']
                or config.namespace != ollama['namespace_pin']):
            raise ValueError('endpoint pin mismatch')
        root_public = bytes.fromhex(bundle['root_public_key'])
    except Exception:
        raise ValueError('explicit valid protected 0600 local-instance bundle required') from None

    seed = _protected(root / 'role.key', key=True)
    history = rk.RoleHistory(root_public, bundle['root_fingerprint'],
                             POLICY_DIGEST, _BundleHistoryAnchors(history_records))
    history.replay(history_records)
    role = context.issuer_namespace.split(':')[2]
    now = int(clock())
    public = history.authorized_key(context.issuer_namespace, role,
                                    context.role_key_id, now, now)
    if ed.public_key(seed) != public or public == history.root:
        raise ValueError('local instance role key mismatch')

    anchor = AnchorProcess(root / 'anchor', initial_heads=bases, initialize=False)
    store = None
    try:
        store = _InstanceStore(root, anchor)
        os.chmod(root / 'main.sqlite', 0o600)
        deny = _Deny()
        probes = EndpointProbes(pid=ollama['pid'], port=ollama['port'],
                                process_pin=ollama['process_pin'],
                                namespace_pin=ollama['namespace_pin'])
        service = LocalService(
            config, store=store, context=context, b2_credentials_path=b2_credentials_path,
            signatures=rk.RealSignatures(
                history, {context.role_key_id: seed},
                _Grants(context.issuer_namespace, context.role_key_id), clock),
            anchors=anchor, reconciliation_owner=deny, run=run, scope=scope,
            terms=terms, profile=PROFILE, owner=deny, disclosures=deny,
            outcomes=deny, verifier=deny, receiver=deny, tickets=deny,
            attestations=probes, envelopes=deny, live=deny, clock=clock)
        return Instance(service, store, anchor)
    except BaseException:
        if store is not None:
            store.close()
        anchor.close()
        raise


def factory():
    """Deployment factory for w1.lbs.service --factory."""
    path = os.environ.get('LBS_B2_CREDENTIALS_PATH')
    if path is None:
        logging.getLogger(__name__).warning('B2 anchoring disabled, local anchor only')
    return assemble_instance(os.environ.get('LBS_INSTANCE_DIR', '/home/ubuntu/lbs-instance'),
                             b2_credentials_path=path).service
