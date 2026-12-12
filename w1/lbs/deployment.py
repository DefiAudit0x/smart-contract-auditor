"""Explicit file-backed Stage 3E assembly; no authority or key provisioning.

DeploymentConfig holds paths only (including key-file paths, never key bytes).
The protected settings JSON has exactly service/context/initial_heads entries:
ServiceConfig fields, canonical SigningContext, and namespace -> SealRef bases.
Trusted deployment code supplies authentic history/grants and all other ports,
plus run-bound invocation arguments. No config is imported or executed.
"""
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import stat

from . import canonical as c, ed25519 as ed
from .anchor_process import AnchorProcess
from .receiver import ReceiverStore
from .rolekeys import RealSignatures
from .service import LocalService, ServiceConfig
from .wiring import LBSInvocation


@dataclass(frozen=True)
class DeploymentConfig:
    settings_path: str
    key_paths: dict
    main_store_path: str
    anchor_directory: str

    def __post_init__(self):
        paths = (self.settings_path, self.main_store_path, self.anchor_directory)
        if (any(type(p) is not str or not p for p in paths)
                or type(self.key_paths) is not dict or not self.key_paths
                or any(type(k) is not str or not k or type(p) is not str or not p
                       for k, p in self.key_paths.items())):
            raise ValueError('explicit configuration paths required')


def _protected(path, *, key=False):
    """Check the opened inode, refuse symlinks, and suppress sensitive errors."""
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


@dataclass(repr=False)
class Deployment:
    service: LocalService
    invocation: LBSInvocation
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


def assemble(config, *, history, grants, service_arguments, invocation_arguments,
             initialize_anchor=False):
    """Return service + fresh invocation, or fail closed with resources closed.

    service_arguments are LocalService's explicit ports/run/scope/terms/profile
    and clock; store/context/signatures/anchors are assembled here. Invocation
    arguments are LBSInvocation's explicit run binding, probes and clock.
    initialize_anchor=True is an explicit first-provisioning action only.
    Raw seeds stay inside RealSignatures; no seed is logged or returned as data.
    """
    if type(config) is not DeploymentConfig:
        raise ValueError('explicit deployment configuration required')
    required = {'reconciliation_owner', 'run', 'scope', 'terms', 'profile', 'owner',
                'disclosures', 'outcomes', 'verifier', 'receiver', 'tickets',
                'attestations', 'envelopes', 'live', 'clock'}
    invocation_required = {'admission', 'scope', 'profile', 'endpoint_ref', 'probes',
                           'observation_ref', 'clock'}
    if (history is None or grants is None or type(service_arguments) is not dict
            or set(service_arguments) != required
            or any(v is None for v in service_arguments.values())
            or type(invocation_arguments) is not dict
            or not invocation_required <= set(invocation_arguments)
            or set(invocation_arguments) - invocation_required - {'route', 'transport'}
            or any(invocation_arguments[k] is None for k in invocation_required)):
        raise ValueError('explicit authority ports and run configuration required')
    main = Path(config.main_store_path).resolve()
    anchor_directory = Path(config.anchor_directory).resolve()
    if main.parent == anchor_directory or main.is_relative_to(anchor_directory):
        raise ValueError('separate main and anchor directories required')
    try:
        settings = json.loads(_protected(config.settings_path))
        if set(settings) != {'service', 'context', 'initial_heads'}:
            raise ValueError('settings')
        service_settings = dict(settings['service'])
        service_settings['stages'] = tuple(service_settings['stages'])
        service_config = ServiceConfig(**service_settings)
        context = c.decode_value(c.SigningContext, settings['context'])
        bases = {ns: c.decode_value(c.SealRef, ref) for ns, ref in settings['initial_heads'].items()}
        if context.issuer_namespace not in bases or context.role_key_id not in config.key_paths:
            raise ValueError('missing context key/base')
    except Exception:
        raise ValueError('explicit valid protected deployment settings required') from None
    pins = invocation_arguments['probes']
    if (invocation_arguments['scope'] != service_arguments['scope'].ref
            or invocation_arguments['profile'] != service_arguments['profile']
            or (pins.listener_pin, pins.process_pin, pins.namespace_pin)
            != (service_config.listener, service_config.process, service_config.namespace)):
        raise ValueError('deployment invocation scope/profile/endpoint pins mismatch')
    seeds = {key: _protected(path, key=True) for key, path in config.key_paths.items()}
    # Check every supplied seed against the externally authenticated current
    # role history before opening stores or writing any service event.
    now = int(service_arguments['clock']())
    role = context.issuer_namespace.split(':')[2]
    for key, seed in seeds.items():
        public = history.authorized_key(context.issuer_namespace, role, key, now, now)
        if ed.public_key(seed) != public or public == history.root:
            raise ValueError('deployment role key mismatch')
    signatures = RealSignatures(history, seeds, grants, service_arguments['clock'])
    anchor = AnchorProcess(anchor_directory, initial_heads=bases, initialize=initialize_anchor)
    store = None
    try:
        store = ReceiverStore(str(main), anchor)
        local = LocalService(service_config, store=store, context=context,
            signatures=signatures, anchors=anchor, **service_arguments)
        invocation = LBSInvocation(local, **invocation_arguments)
        return Deployment(local, invocation, store, anchor)
    except BaseException:
        if store is not None:
            store.close()
        anchor.close()
        raise
