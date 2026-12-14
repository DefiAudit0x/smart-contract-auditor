"""Local Stage 3E assembly; explicit deployment ports, no model transport.

Run with ``python -m w1.lbs.service --factory deployment_module:assemble``.
The factory supplies keys, authenticating ports and durable stores and returns
LocalService. Nothing creates an owner, anchor, qualification or allowlist.
Serve on the assembly thread (the existing SQLite store is thread-affine).
"""
import argparse
import base64
from dataclasses import dataclass
import importlib
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import time

from . import canonical as c
from . import service_spec as ss
from .endpoint import DEFAULT_OLLAMA_PORT, destination, endpoint_urls
from .boundary import RuntimeBoundary
from .gates import Envelope, ProcessingGates
from .isolation import Endpoint
from .recovery import EventLog
from .service_anchor import AnchorUnavailable, ServiceAnchor
from .stage_consent import StageConsent


@dataclass(frozen=True)
class ServiceConfig:
    stages: tuple
    source_limit: int
    report_limit: int
    request_limit: int
    listener: str
    process: str
    namespace: str
    host: str = '127.0.0.1'
    port: int = 0
    spec_version: str = 'lbs-installed-service/v1'
    permit_lifetime: int = 10
    ollama_port: int = DEFAULT_OLLAMA_PORT

    def __post_init__(self):
        destination(self.ollama_port)
        if self.host != '127.0.0.1':
            raise ValueError('127.0.0.1 loopback bind required')
        if type(self.port) is not int or not 0 <= self.port < 65536:
            raise ValueError('invalid listener port')

    def encoded(self):
        return c.canonical_json(self.__dict__)


# All four identities name actual installed Python modules. Configuration
# means the spec/config validation module; config_hash pins explicit settings.
COMPONENTS = ('w1.lbs.service', 'w1.lbs.gates', 'w1.lbs', 'w1.lbs.service_spec')


def component_bytes():
    return tuple(Path(importlib.import_module(name).__file__).read_bytes() for name in COMPONENTS)


def pin_spec(config, authority_ref):
    raw = component_bytes()
    components = tuple(ss.Component(module=name, version='stage3e-slice1', code_digest=ss.sha(data),
        config_hash=ss.sha(config.encoded()), authority_ref=authority_ref) for name, data in zip(COMPONENTS, raw))
    return ss.InstalledServiceSpec(spec_version=config.spec_version, intake_route='/lbs/gates/upload',
        variant=ss.VARIANT, encoding='utf-8-strict-lossless', suffix='.sol', upload_count=1,
        stages=config.stages, handler=components[0], preparer=components[1], package=components[2],
        configuration=components[3], source_limit=config.source_limit, report_limit=config.report_limit,
        request_limit=config.request_limit, endpoint_urls=endpoint_urls(config.ollama_port),
        ollama_port=config.ollama_port, listener=config.listener, process=config.process,
        namespace=config.namespace, gates=ss.GATES)


def read_deployed(spec, config):
    handler, preparer, package, configuration = component_bytes()
    settings = config.encoded()
    return ss.DeployedIdentity(spec_bytes=spec.spec_bytes, spec_version=config.spec_version,
        route='/lbs/gates/upload', handler_module=COMPONENTS[0], handler_version='stage3e-slice1',
        handler_bytes=handler, config_bytes=settings, preparer_bytes=preparer, preparer_config_bytes=settings,
        package_bytes=package, package_config_bytes=settings, configuration_bytes=configuration,
        configuration_config_bytes=settings, listener=config.listener, process=config.process, namespace=config.namespace)


def _port(port, *methods):
    if port is None or any(not callable(getattr(port, method, None)) for method in methods):
        raise ValueError('explicit port required: ' + ','.join(methods))


class LocalService:
    def __init__(self, config, *, store, context, signatures, anchors, reconciliation_owner,
                 run, scope, terms, profile, owner, disclosures, outcomes, verifier, receiver,
                 tickets, attestations, envelopes, live, clock=time.time, b2_credentials_path=None):
        for port, methods in ((anchors, ('persist', 'confirm', 'confirm_ledger', 'initial_head', 'current_head')),
                (reconciliation_owner, ('authorize', 'confirm_reconciliation')), (owner, ('authorize',)),
                (disclosures, ('validate',)), (outcomes, ('confirm',)), (verifier, ('verify', 'read', 'resolve')),
                (receiver, ('receive',)), (tickets, ('lookup',)),
                (attestations, ('listener', 'process', 'namespace')), (envelopes, ('confirm',)), (live, ('validate',))):
            _port(port, *methods)
        _port(clock, '__call__')
        self.config, self.clock = config, clock
        self.spec = pin_spec(config, context.authority_ref)
        self.log = EventLog(store, context, signatures, anchors, owner=reconciliation_owner)
        if b2_credentials_path is not None:
            self.log.enable_service_anchor(ServiceAnchor(b2_credentials_path))
        self.registry = ss.SpecRegistry(self.log, self.spec)
        self.consents = StageConsent(self.log, run, scope, terms, profile=profile,
            owner=owner, disclosures=disclosures, outcomes=outcomes)
        self.boundary = RuntimeBoundary(self.log, self.spec)
        deployed = self.verify_readback()
        self.boundary_ref = self.boundary.check(deployed, now=int(clock()))
        self.boundary_record = self.log.events('runtime-boundary')[-1][0]
        self.gates = ProcessingGates(self.log, verifier, receiver, tickets, self.consents, self.spec, self.registry,
            deployed=deployed, attestations=attestations, envelopes=envelopes, live=live,
            permit_lifetime=config.permit_lifetime)

    def verify_readback(self):
        supplied = read_deployed(self.spec, self.config)
        ss.verify_deployed(self.spec, supplied)
        return supplied

    def _current(self):
        deployed = self.verify_readback()
        if self.registry.current_digest() != self.spec.spec_digest:
            raise ValueError('superseded service')
        self.boundary.recompute(self.boundary_record, deployed)
        self.gates.deployed = deployed

    def identity(self):
        self._current()
        return dict(spec_digest=self.spec.spec_digest, boundary_commitment_ref=c.primitive(self.boundary_ref))

    def gate(self, boundary, **arguments):
        self._current()
        return self.gates.gate(boundary, **arguments)

    def consume_invocation(self, permit, endpoint, *, now):
        self._current()
        return self.gates.consume_invocation(permit, endpoint, now=now)

    def http_gate(self, boundary, payload):
        # Only data are decoded here. No caller-supplied clock, code, ports,
        # callbacks or destination adapters can enter the serving process.
        allowed = {'admission', 'stage', 'scope', 'profile', 'envelope', 'endpoint', 'previous', 'observation_ref'}
        if type(payload) is not dict or set(payload) - allowed:
            raise ValueError('invalid gate input')
        args = dict(payload)
        for name in ('admission', 'previous'):
            if args.get(name) is not None:
                args[name] = c.SignedRecord(c.canonical_json(args[name]))
        for name in ('scope', 'observation_ref'):
            if args.get(name) is not None:
                args[name] = c.decode_value(c.SealRef, args[name])
        args['endpoint'] = c.decode_value(Endpoint, args['endpoint'])
        env = dict(args['envelope'])
        for name in ('source', 'first_report', 'request'):
            env[name] = base64.b64decode(env[name], validate=True)
        args['envelope'] = Envelope(**env)
        args['now'] = int(self.clock())
        permit = self.gate(boundary, **args)
        if boundary == 'invocation':
            self.consume_invocation(permit, args['endpoint'], now=args['now'])
        return dict(permit=permit.envelope)

    def server(self):
        service = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass  # Never log submitted source, reports or URLs.

            def reply(self, status, value):
                raw = c.canonical_json(value)
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path != '/health':
                    return self.reply(404, {})
                try:
                    self.reply(200, service.identity())
                except AnchorUnavailable:
                    self.reply(503, {'error': 'B2 anchor unavailable'})
                except Exception:
                    self.reply(503, {})

            def do_POST(self):
                routes = {'/lbs/gates/' + gate: gate for gate in ss.GATES}
                if self.path not in routes:
                    return self.reply(404, {})
                try:
                    if self.headers.get('Transfer-Encoding') is not None:
                        raise ValueError('chunked input refused')
                    lengths = self.headers.get_all('Content-Length', [])
                    if len(lengths) != 1:
                        raise ValueError('exact length required')
                    size = int(lengths[0])
                    if not 0 < size <= service.spec.request_limit * 4 + 131072:
                        raise ValueError('request limit')
                    self.connection.settimeout(5)
                    result = service.http_gate(routes[self.path], json.loads(self.rfile.read(size)))
                    self.reply(200, result)
                except AnchorUnavailable:
                    self.reply(503, {'error': 'B2 anchor unavailable'})
                except Exception:
                    self.reply(403, {})

        if self.config.host != '127.0.0.1':
            raise ValueError('127.0.0.1 loopback bind required')
        self._current()
        return HTTPServer((self.config.host, self.config.port), Handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--factory', required=True, help='explicit deployment assembly module:callable')
    args = parser.parse_args()
    module, name = args.factory.split(':', 1)
    service = getattr(importlib.import_module(module), name)()
    # When run as __main__, this module is loaded twice; the factory's
    # LocalService class comes from w1.lbs.service, so check against that.
    canonical = importlib.import_module('w1.lbs.service').LocalService
    if not isinstance(service, canonical):
        raise ValueError('deployment factory must return LocalService')
    with service.server() as server:
        server.serve_forever()


if __name__ == '__main__':
    main()
