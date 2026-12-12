"""Explicit Standard-only LBS transport. No cache, retries or provider fallback.

Deployment supplies a run-bound LocalService and authentic Admission/Scope,
endpoint reference and EndpointProbes; none are inferred from user input.
"""
import http.client
import json
from urllib.parse import urlsplit

from .gates import Envelope
from . import canonical as c
from .service_spec import sha
from .isolation import Endpoint
from ..transport import AttemptSeries


class LoopbackTransport:
    """One HTTP request, no proxy/environment routing and no redirects."""
    def send(self, endpoint, request):
        url = urlsplit(endpoint.configured_url)
        if (url.scheme, url.netloc, url.path) not in (
                ('http', '127.0.0.1:11434', '/api/generate'),
                ('http', '127.0.0.1:11434', '/api/chat')) or url.query or url.fragment:
            raise ValueError('fixed loopback model route required')
        connection = http.client.HTTPConnection('127.0.0.1', 11434, timeout=300)
        try:
            connection.request('POST', url.path, body=request, headers={'Content-Type': 'application/json'})
            response = connection.getresponse()
            if response.status != 200:
                raise ValueError('model HTTP failure (redirects refused)')
            body = json.loads(response.read())
            result = body.get('response') if url.path == '/api/generate' else body.get('message', {}).get('content')
            if not isinstance(result, str) or not result.strip() or 'error' in body:
                raise ValueError('missing model result')
            return result
        finally:
            connection.close()


class LBSInvocation:
    """Fresh per-W1-run coordinator; gates remain the authority for every send."""
    def __init__(self, client, *, admission, scope, profile, endpoint_ref, probes,
                 observation_ref, clock, transport=None, route='/api/generate'):
        if client is None or any(not callable(getattr(client, n, None)) for n in ('gate', 'consume_invocation')):
            raise ValueError('configured LBS gate client required')
        if route not in ('/api/generate', '/api/chat') or probes.port != 11434:
            raise ValueError('fixed Ollama endpoint required')
        self.client, self.clock = client, clock
        self.admission, self.scope, self.profile = admission, scope, profile
        self.observation_ref = observation_ref
        self.endpoint = Endpoint(ref=endpoint_ref, configured_url='http://127.0.0.1:11434' + route,
            requested_destination='127.0.0.1:11434', actual_peer='127.0.0.1:11434',
            proxy_enabled=False, redirect_enabled=False, listener=probes.listener_pin,
            process=probes.process_pin, namespace=probes.namespace_pin)
        self.transport = transport if transport is not None else LoopbackTransport()
        self.previous = None
        self.next_stage = 0
        self.failed = False

    def _gate(self, name, stage, envelope):
        self.previous = self.client.gate(name, admission=self.admission, stage=stage,
            scope=self.scope, profile=self.profile, envelope=envelope, endpoint=self.endpoint,
            now=int(self.clock()), previous=self.previous, observation_ref=self.observation_ref)
        return self.previous

    def send(self, permit, request):
        # This method deliberately has no optional/no-permit transport branch.
        if type(permit) is not c.SignedRecord:
            raise ValueError('exact chained gate permit required')
        bindings = json.loads(permit.core['payload']['bindings_json'])
        if (bindings.get('boundary') != 'invocation'
                or bindings.get('endpoint_digest') != self.endpoint.digest
                or bindings.get('envelope', {}).get('request_digest') != sha(request)):
            raise ValueError('invocation request/endpoint mismatch')
        self.client.consume_invocation(permit, self.endpoint, now=int(self.clock()))
        return self.transport.send(self.endpoint, request)

    def call(self, index, model, prompt, source, first_report, observation):
        if self.failed or index != self.next_stage or index not in (0, 1):
            raise ValueError('fresh ordered LBS stage required')
        # Mark failure sticky even if the transport may have sent before raising.
        self.failed = True
        raw_prompt = prompt.encode('utf-8', 'strict')
        source_offset = raw_prompt.find(source)
        report_offset = raw_prompt.find(first_report) if first_report else 0
        if first_report and report_offset >= 0:
            # The report may quote the source. Account for the separate source
            # section instead of mistaking that quote for a full-source slot.
            source_offset = raw_prompt.find(source, report_offset + len(first_report))
            if source_offset < 0:
                source_offset = raw_prompt[:report_offset].find(source)
        if source_offset < 0 or report_offset < 0:
            raise ValueError('full original source/report required in LBS prompt')
        payload = dict(model=model, stream=False)
        if self.endpoint.configured_url.endswith('/api/chat'):
            payload['messages'] = [dict(role='user', content=prompt)]
        else:
            payload['prompt'] = prompt
        request = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode('utf-8')
        envelope = Envelope(source=source, first_report=first_report, request=request,
            source_offset=source_offset, report_offset=report_offset)
        stage = self.client.spec.stages[index]
        if index == 0:
            self._gate('upload', stage, envelope)
        for name in ('dispatch', 'preparation', 'invocation'):
            self._gate(name, stage, envelope)
        with AttemptSeries(observation).attempt(request.decode('utf-8'), model) as observed:
            result = self.send(self.previous, request)
            if not isinstance(result, str) or not result.strip():
                raise ValueError('missing model result')
            observed.outcome = 'success'
            observed.response(result)
        for name in ('acceptance', 'release'):
            self._gate(name, stage, envelope)
        self.next_stage += 1
        self.failed = False
        return result
