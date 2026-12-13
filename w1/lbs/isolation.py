"""Supplied endpoint/permit isolation checks, with no network or model access.

Does not bind a socket, configure a firewall or prove a live listener. Required
literal-True ports attest supplied listener/process/namespace identity only;
production evidence and endpoint enforcement remain external blockers.
"""
from dataclasses import dataclass
from . import canonical as c
from .rolekeys import require
from .service_spec import sha
from .endpoint import destination, endpoint_urls


@dataclass(frozen=True, kw_only=True)
class Endpoint(c.Value):
    ref: c.SealRef
    configured_url: str
    requested_destination: str
    actual_peer: str
    proxy_enabled: bool
    redirect_enabled: bool
    listener: str
    process: str
    namespace: str

    @property
    def digest(self):
        return sha(c.canonical_json(self))


def verify_endpoint(endpoint, spec, attestations):
    if type(endpoint) is not Endpoint:
        raise ValueError('supplied endpoint identity required')
    c.expect(endpoint.ref, 'EndpointIdentity')
    peer = destination(spec.ollama_port)
    if (spec.endpoint_urls != endpoint_urls(spec.ollama_port)
            or endpoint.configured_url not in spec.endpoint_urls
            or endpoint.requested_destination != peer or endpoint.actual_peer != peer
            or endpoint.proxy_enabled is not False or endpoint.redirect_enabled is not False
            or (endpoint.listener, endpoint.process, endpoint.namespace) != (spec.listener, spec.process, spec.namespace)):
        raise ValueError('numeric loopback/no-proxy/no-redirect/pinned endpoint required')
    require(attestations.listener(endpoint, spec), 'loopback-only listener attestation')
    require(attestations.process(endpoint, spec), 'pinned serving process attestation')
    require(attestations.namespace(endpoint, spec), 'gated network namespace attestation')
    return endpoint.digest


def model_access(gates, permit, endpoint, *, now):
    """Consume a current invocation permit; returns commitment, never model text."""
    return gates.consume_invocation(permit, endpoint, now=now)
