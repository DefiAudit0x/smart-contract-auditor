"""Provider-restricted K13 evidence collection, with fail-closed independent verification.

No model answers, boundary observations, completion records or consent records
are synthesized. Network denial is an execution constraint, never a successful
transport substitute. The qualified registry is a VERIFICATION COPY only.
"""
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, replace
from datetime import date, datetime, timezone
import io
import json
import logging
import os
import socket
from urllib.parse import urlsplit
from unittest.mock import patch

from .acceptance import (CombinationEvidence, MatchEvidence, encode_combination_binding,
                         encode_evidence_artifact, evaluate_acceptance)
from .api import W1Service
from .consent import RELEASE, authorized
from .models import Blocker, CheckResult, Status
from .outcomes import Outcome, StageEvidence
from .reconcile import evaluate_match
from .registry import ConditionalState, DeclaredVariant, Eligibility, Profile, draft_registry
from .store import Purpose, SchemaVersionError

FIXTURE_NAME = "K13Controlled.sol"
FIXTURE = (b"// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n"
           b"contract K13Controlled {\n"
           b"    function answer() external pure returns (uint256) { return 42; }\n}\n")


def qualified_registry_copy():
    """Verification copy; never an operational support/acceptance decision."""
    registry = draft_registry()
    row = next(r for r in registry.rows if r.key == "K13")
    variant = DeclaredVariant(row.variants[0].source, Profile.S,
                              "Verification copy only: controlled UTF-8 Solidity upload",
                              False, "Solidity", ".sol", "UTF-8")
    qualified = replace(row, conditional_acceptance=ConditionalState.ESTABLISHED,
                        evidence_verified=True, variants=(variant,))
    return replace(registry, rows=tuple(qualified if r.key == "K13" else r
                                       for r in registry.rows))


@dataclass(frozen=True)
class Production:
    bundle: CombinationEvidence
    entry: object
    review: object
    response: dict
    artifact_refs: tuple[str, ...]
    stage_evidence_refs: tuple[str, ...]
    phase1_refs: tuple[str, ...]
    http_exercised: bool
    consent_response: dict | None
    network_failures: tuple[str, ...] = ()


def _denied(*args, **kwargs):
    raise RuntimeError("K13 verifier forbids network and external execution")


def _authorize_ollama_request(request, *, model, base_url, api_key):
    """Authorize only the configured, unauthenticated local Ollama API call."""
    endpoint = urlsplit(base_url)
    url = urlsplit(request.url)
    if (api_key or endpoint.scheme != "http" or endpoint.hostname != "127.0.0.1" or
            endpoint.port != 11434 or endpoint.path not in ("", "/") or endpoint.query or endpoint.fragment or
            url.scheme != "http" or url.hostname != "127.0.0.1" or url.port != 11434 or
            url.path != "/api/generate" or url.query or url.fragment or
            url.username is not None or url.password is not None or
            request.method.upper() != "POST" or
            getattr(request, "headers", {}).get("Authorization")):
        return _denied()
    try:
        payload = json.loads(request.body)
    except (TypeError, ValueError):
        return _denied()
    if (not isinstance(payload, dict) or payload.get("model") != model or
            not isinstance(payload.get("prompt"), str) or payload.get("stream") is not False):
        return _denied()
    return payload


@contextmanager
def _provider_guard(failures):
    """Isolated-process guard: OpenRouter HTTPS, Ollama loopback, or offline.

    URL authorization precedes DNS and sockets. Only addresses resolved for the
    approved request may connect; redirects are disabled. A transport failure
    latches the guard closed for the rest of the run. This is a verifier
    constraint, not a sandbox for hostile Python.

    Egress note (Muse fix, 2026-12-06): this VM routes ALL egress through its
    runtime HTTP proxy (https_proxy env); a direct connection is intercepted
    and fails with SSL WRONG_VERSION_NUMBER, and the proxy is also the point
    where the authd surrogate is exchanged for the real credential. The guard
    therefore allows connections to the ambient proxy host/port (read from
    the environment) in addition to openrouter.ai:443. The destination is
    still enforced by the URL check in guarded_send; the proxy cannot change
    it. Without a proxy in the environment the guard behaves as before
    (direct connection to openrouter.ai only).
    """
    import requests
    import subprocess
    import config
    from agents import llm_client

    proxy_url = urlsplit(os.environ.get("https_proxy") or
                         os.environ.get("HTTPS_PROXY") or "")
    proxy_host = proxy_url.hostname
    proxy_port = proxy_url.port or (443 if proxy_url.scheme == "https" else 80)
    scope = ContextVar("k13_https_scope", default=None)
    send = requests.sessions.Session.send
    resolve = socket.getaddrinfo
    connect = socket.socket.connect

    def guarded_resolve(host, port, *args, **kwargs):
        addresses = scope.get()
        allowed = (host == "openrouter.ai" and port == 443) or (
            proxy_host is not None and host == proxy_host and port == proxy_port) or (
            config.API_PROVIDER == "ollama" and host == "127.0.0.1" and port == 11434)
        if addresses is None or not allowed:
            return _denied()
        result = resolve(host, port, *args, **kwargs)
        addresses.update(item[4] for item in result)
        return result

    def guarded_connect(sock, address):
        addresses = scope.get()
        if addresses is None or address not in addresses or sock.type != socket.SOCK_STREAM:
            return _denied()
        return connect(sock, address)

    def guarded_send(session, request, **kwargs):
        key = os.environ.get("OPENROUTER_API_KEY", "")
        url = urlsplit(request.url)
        if config.API_PROVIDER == "ollama":
            if failures:
                return _denied()
            _authorize_ollama_request(request, model=config.OLLAMA_MODEL,
                                      base_url=config.OLLAMA_BASE_URL,
                                      api_key=config.OLLAMA_API_KEY)
            # Local Ollama calls must not inherit the VM's ambient egress proxy.
            kwargs.update(proxies={"http": "", "https": ""}, allow_redirects=False)
            token = scope.set(set())
            try:
                return send(session, request, **kwargs)
            except requests.RequestException as exc:
                failures.append(type(exc).__name__ + ": " + str(exc))
                raise
            finally:
                scope.reset(token)
        if (not key or failures or url.scheme != "https" or url.hostname != "openrouter.ai"
                or url.port not in (None, 443) or url.username is not None or url.password is not None):
            return _denied()
        payload = json.loads(request.body)
        model = payload.get("model", "")
        if model != "openrouter/free" and not model.endswith(":free"):
            raise RuntimeError("K13 verifier requires a free OpenRouter model")
        # Verify with the runtime's CA bundle, NOT certifi: the egress proxy
        # terminates TLS with the runtime MITM CA, which certifi does not
        # trust. requests resolves verify=True to this bundle in request(),
        # but overwriting verify=True here would clobber the resolved path
        # back to certifi and fail verification. Keep verification ON.
        ca_bundle = (os.environ.get("REQUESTS_CA_BUNDLE")
                     or os.environ.get("CURL_CA_BUNDLE")
                     or os.environ.get("SSL_CERT_FILE") or True)
        kwargs.update(verify=ca_bundle, allow_redirects=False)
        token = scope.set(set())
        try:
            return send(session, request, **kwargs)
        except requests.RequestException as exc:
            failures.append((type(exc).__name__ + ": " + str(exc)).replace(key, "[REDACTED]"))
            raise
        finally:
            scope.reset(token)

    with ExitStack() as stack:
        stack.enter_context(patch.object(requests.sessions.Session, "send", guarded_send))
        stack.enter_context(patch.object(socket, "getaddrinfo", guarded_resolve))
        stack.enter_context(patch.object(socket.socket, "connect", guarded_connect))
        for target, name in ((socket.socket, "connect_ex"), (socket.socket, "sendto"),
                             (socket.socket, "sendmsg"), (socket, "gethostbyname"),
                             (socket, "gethostbyname_ex"), (socket, "gethostbyaddr"),
                             (subprocess, "Popen")):
            if hasattr(target, name):
                stack.enter_context(patch.object(target, name, side_effect=_denied))
        for name in dir(os):
            if name in ("system", "fork", "forkpty", "posix_spawn", "posix_spawnp") or name.startswith(("exec", "spawn")):
                stack.enter_context(patch.object(os, name, side_effect=_denied))
        # The legacy client logs key suffixes. Suppress logging, not execution.
        disabled = logging.root.manager.disable
        logging.disable(logging.CRITICAL)
        stack.callback(logging.disable, disabled)
        stack.enter_context(patch.object(llm_client.console, "log", return_value=None))
        yield


def _check(ok, refs, reason):
    return CheckResult(Status.MATCH if ok else Status.INCONCLUSIVE,
                       () if ok else (Blocker("k13-unproven", reason, None, None, False),),
                       tuple(refs))


def produce_k13_evidence(store, governance, *, actor, http=False):
    """Execute the actual configured service and collect its real records.

    Unavailable execution remains unresolved. In particular this function never
    installs test model responses or an invented downstream boundary observer.
    HTTP mode uses the existing authenticated Flask routes and consent handler.
    The supplied LocalEvidenceStore and governance retain all failed-run proof.
    This process-local network guard is intended for isolated verifier runs.
    """
    import config
    key = os.environ.get("OPENROUTER_API_KEY", "")
    if config.API_PROVIDER == "ollama":
        endpoint = urlsplit(config.OLLAMA_BASE_URL)
        if (key or config.OLLAMA_API_KEY or endpoint.scheme != "http" or
                endpoint.hostname != "127.0.0.1" or endpoint.port != 11434 or
                endpoint.path not in ("", "/")):
            raise RuntimeError("K13 local mode requires unauthenticated Ollama at http://127.0.0.1:11434")
    elif config.API_PROVIDER != "openrouter":
        raise RuntimeError("K13 verifier permits only OpenRouter or loopback Ollama")
    if key and config.API_PROVIDER != "openrouter":
        raise RuntimeError("K13 verifier permits only the OpenRouter provider")
    model = (config.OLLAMA_MODEL if config.API_PROVIDER == "ollama" else
             config.GROQ_MODEL if config.API_PROVIDER == "groq" else config.OPENROUTER_MODEL)
    if key:
        model = os.environ.get("OPENROUTER_MODEL", config.OPENROUTER_MODEL)
        if model != "openrouter/free" and not model.endswith(":free"):
            raise RuntimeError("K13 verifier requires a free OpenRouter model")
    failures = []
    service = W1Service(store, actor=actor, models=(model, model),
                        clock=lambda: datetime.now(timezone.utc).isoformat(),
                        governance=governance)
    with ExitStack() as stack:
        # Restrict rotation to this run's environment key; no .env fallback.
        stack.enter_context(patch.object(config, "OPENROUTER_API_KEYS", [key] if key else []))
        stack.enter_context(_provider_guard(failures))
        if http:
            import tempfile
            directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="k13-staging-"))
            # api_mode also cleans its upload directory at import time.
            stack.enter_context(patch.object(tempfile, "gettempdir", return_value=directory))
            import api_mode
            stack.enter_context(patch.object(api_mode, "API_KEY", "k13-local-verifier"))
            stack.enter_context(patch.dict(api_mode.app.config, W1_SERVICE=service, TESTING=True))
            # Cleanup is outside W1; isolate it from unrelated uploads.
            stack.enter_context(patch.object(api_mode, "UPLOAD_DIR", directory))
            client = api_mode.app.test_client()
            headers = {"X-API-Key": "k13-local-verifier"}
            response = client.post("/v1/analyze/file", headers=headers,
                data={"file": (io.BytesIO(FIXTURE), FIXTURE_NAME), "w1_enabled": "true"})
            if response.status_code != 200:
                raise RuntimeError("real K13 HTTP upload failed: " + str(response.status_code))
            result = response.get_json()
        else:
            result = service.submit(FIXTURE, FIXTURE_NAME)
        run = result["run_id"]
        disclosure = service.disclosure(run)
        consent_response = None
        if disclosure is not None:
            # Explicit verifier action on this exact disclosure. Unknown subset
            # must still prevent release, even with this actual authorization.
            data = dict(disclosure_id=disclosure.identity, dimension="profile",
                        action=RELEASE, confirmation_ref="K13 verifier explicit limited-release request")
            if http:
                response = client.post("/v1/w1/runs/" + run + "/consent", headers=headers, json=data)
                if response.status_code != 200:
                    raise RuntimeError("real consent continuation failed")
                consent_response = response.get_json()
            else:
                consent_response = service.consent(run, data)
    return replace(collect_k13_evidence(service, run, result, http=http,
                                       consent_response=consent_response),
                   network_failures=tuple(failures))


def collect_k13_evidence(service, run, response, *, http=False, consent_response=None):
    """Read back actual run evidence; never turn an incomplete stage into Match."""
    created = service.created(run)
    admission = service.read(created["admission"])
    snapshot = service.read(created["snapshot"])
    records = []
    for ref in service.refs(run):
        try:
            read = service.store.read_record(ref, identity=service.actor, purpose=Purpose.REVIEW)
        except SchemaVersionError:
            continue  # Raw source, prompt and output artifacts are not records.
        if read.valid:
            records.append((ref, read.record))
    stages = tuple((ref, value) for ref, value in records if isinstance(value, StageEvidence))
    outcomes = tuple((ref, value) for ref, value in records if isinstance(value, Outcome))
    proofs, envelopes, phases = [], [], []
    for ref, stage in stages:
        envelope = service.put(run, encode_evidence_artifact(stage.evidence), "phase1-evidence")
        envelopes.append(envelope)
        decision = evaluate_match(stage.record, stage.evidence)
        if decision.decision.status is Status.MATCH:
            record_ref = next(r for r, record in records if record == stage.record)
            proofs.append(MatchEvidence(record_ref, envelope, stage.record, stage.evidence))
        # Verifier observation of a real persisted phase, not a stage-completion
        # assertion. The underlying record includes the actual failure state.
        phases.append(service.put(run, json.dumps(dict(row_id="K13", chain_id=run,
            kind="verifier-stage-readback", stage_record_ref=ref,
            phase1_ref=envelope, independent_match=decision.decision.status.value), sort_keys=True),
            "verifier-phase-readback"))
    events = service.events(run)
    disclosure_refs = tuple(e.data["ref"] for e in events if e.kind == "w1-disclosure")
    consent_refs = tuple(e.data["ref"] for e in events if e.kind == "w1-authorization")
    disclosure = service.disclosure(run)
    own_outcome = outcomes[-1][1] if outcomes else None
    row = next(r for r in draft_registry().rows if r.key == "K13")
    eligibility = _check(row.eligibility is Eligibility.K, (created["snapshot"],), "eligibility unknown")
    mapping = _check(admission.profile == "Standard" and admission.status == "ADMITTED",
                     (created["admission"], created["declaration"]), "admission/mapping unresolved")
    variant = _check(admission.support_variant is not None,
                     (created["admission"], created["snapshot"]),
                     "deployment support variant is not explicitly qualified")
    chain = _check(len(proofs) == 2 and own_outcome is not None and own_outcome.complete,
                   tuple(r for r, _ in stages + outcomes), "required stages did not complete with independent MATCH")
    consent = _check(disclosure is not None and bool(consent_refs) and
                     authorized(disclosure, service.grants(run), actor=service.actor),
                     disclosure_refs + consent_refs, "unknown analyzed subset prevents valid limited-release consent")
    # Standard execute() creates no child runs. Check actual ledger rather than
    # inventing a child ID to satisfy a verifier field.
    children = tuple(e.data["run_id"] for e in service.store.events(identity=service.actor)
                     if e.kind == "w1-created" and e.data.get("parent") == run)
    item = CombinationEvidence("K13", draft_registry().version, eligibility, mapping, variant,
        chain, consent, tuple(proofs), (run,), tuple(phases), created["snapshot"], disclosure_refs[-1] if disclosure_refs else None,
        consent_refs, children)
    item = replace(item, binding_ref=service.put(run, encode_combination_binding("K13", item), "combination-binding"))
    review = evaluate_acceptance(qualified_registry_copy(), service.store, service.governance,
        identity=service.actor, on=date.today(), evidence=(item,))
    entry = next(e for e in review.matrix.entries if e.combination == "K13")
    if not service.check(entry.evidence_refs + tuple(envelopes)).valid:
        raise OSError("verifier evidence read-back failed")
    return Production(item, entry, review, response, service.refs(run),
                      tuple(r for r, _ in stages), tuple(envelopes), http, consent_response)
