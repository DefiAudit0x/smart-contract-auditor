"""Immutable installed-service pins, supplied-byte readback, signed supersession.

This specifies a candidate service; it neither installs nor attests a live one.
OPEN deployment/observer envelopes remain external. All hashes are SHA-256.
"""
from dataclasses import dataclass
import hashlib
import json
from . import canonical as c
from .endpoint import DEFAULT_OLLAMA_PORT, endpoint_urls

GATES = ('upload', 'dispatch', 'preparation', 'invocation', 'acceptance', 'release')
VARIANT = 'single-sol'


def sha(data):
    if type(data) is not bytes:
        raise ValueError('actual supplied bytes required')
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True, kw_only=True)
class Component(c.Value):
    module: str
    version: str
    code_digest: str
    config_hash: str
    authority_ref: c.SealRef

    def __post_init__(self):
        super().__post_init__()
        c.hex32(self.code_digest); c.hex32(self.config_hash)
        c.expect(self.authority_ref, 'AuthorityGrant')


@dataclass(frozen=True, kw_only=True)
class InstalledServiceSpec(c.Value):
    spec_version: str
    intake_route: str
    variant: str
    encoding: str
    suffix: str
    upload_count: int
    stages: tuple[str, ...]
    handler: Component
    preparer: Component
    package: Component
    configuration: Component
    source_limit: int
    report_limit: int
    request_limit: int
    endpoint_urls: tuple[str, ...]
    listener: str
    process: str
    namespace: str
    gates: tuple[str, ...]
    ollama_port: int = DEFAULT_OLLAMA_PORT

    def __post_init__(self):
        for limit in (self.source_limit, self.report_limit, self.request_limit):
            if type(limit) is not int or limit <= 0:
                raise ValueError('fixed candidate positive integer service limits required')
        if (type(self.stages) is not tuple or len(self.stages) != 2
                or len(set(self.stages)) != 2
                or any(type(s) is not str or not s for s in self.stages)):
            raise ValueError('fixed candidate exact two distinct stage identities required')
        super().__post_init__()
        if (not self.spec_version.startswith('lbs-installed-service/v') or self.variant != VARIANT
                or self.encoding != 'utf-8-strict-lossless' or self.suffix != '.sol' or self.upload_count != 1
                or self.gates != GATES
                or self.endpoint_urls != endpoint_urls(self.ollama_port)):
            raise ValueError('fixed candidate/service gate/isolation policy mismatch')

    @property
    def spec_bytes(self):
        return c.canonical_json(self)

    @property
    def spec_digest(self):
        return sha(self.spec_bytes)


@dataclass(frozen=True, kw_only=True)
class DeployedIdentity:
    spec_bytes: bytes
    spec_version: str
    route: str
    handler_module: str
    handler_version: str
    handler_bytes: bytes
    config_bytes: bytes
    preparer_bytes: bytes
    preparer_config_bytes: bytes
    package_bytes: bytes
    package_config_bytes: bytes
    configuration_bytes: bytes
    configuration_config_bytes: bytes
    listener: str
    process: str
    namespace: str


def verify_deployed(spec, supplied):
    if type(supplied) is not DeployedIdentity:
        raise ValueError('actual deployed identity/bytes required')
    pairs = ((supplied.spec_bytes, spec.spec_bytes), (sha(supplied.spec_bytes), spec.spec_digest),
        (supplied.spec_version, spec.spec_version), (supplied.route, spec.intake_route),
        (supplied.handler_module, spec.handler.module), (supplied.handler_version, spec.handler.version),
        (sha(supplied.handler_bytes), spec.handler.code_digest), (sha(supplied.config_bytes), spec.handler.config_hash),
        (sha(supplied.preparer_bytes), spec.preparer.code_digest), (sha(supplied.preparer_config_bytes), spec.preparer.config_hash),
        (sha(supplied.package_bytes), spec.package.code_digest), (sha(supplied.package_config_bytes), spec.package.config_hash),
        (sha(supplied.configuration_bytes), spec.configuration.code_digest),
        (sha(supplied.configuration_config_bytes), spec.configuration.config_hash),
        (supplied.listener, spec.listener), (supplied.process, spec.process), (supplied.namespace, spec.namespace))
    if any(x != y for x, y in pairs):
        raise ValueError('deployed identity differs from pinned spec')
    return spec.spec_digest


class SpecRegistry:
    def __init__(self, log, initial):
        self.log, self.initial = log, initial

    def current_digest(self):
        digest = self.initial.spec_digest
        versions = {self.initial.spec_version}
        for _, b in self.log.events('spec-supersession'):
            new_spec = c.decode_value(InstalledServiceSpec, json.loads(b['new_spec']))
            if new_spec.spec_digest != b['new_digest'] or new_spec.spec_version != b['new_version']:
                raise ValueError('supersession spec bytes/digest/version mismatch')
            if b['old_digest'] != digest or b['new_version'] in versions:
                raise ValueError('spec supersession chain/version mismatch')
            versions.add(b['new_version']); digest = b['new_digest']
        return digest

    def supersede(self, old, new, *, now):
        with self.log.serialized():
            if old.spec_digest != self.current_digest() or old.spec_version == new.spec_version:
                raise ValueError('explicit NEW spec version required')
            return self.log.append('spec-supersession', dict(old_digest=old.spec_digest,
                new_digest=new.spec_digest, old_version=old.spec_version, new_version=new.spec_version,
                new_spec=new.spec_bytes.decode()), now=now, expected_head=self.log.replay()[0])
