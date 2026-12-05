import asyncio
import json
import logging
import re
import time
from contextlib import contextmanager
from dataclasses import replace

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional

import requests

from config import (
    OPENROUTER_BASE_URL, FREE_MODELS, MODEL_FALLBACK_CHAIN,
    API_PROVIDER, TEMPERATURE, MAX_RETRIES, INITIAL_BACKOFF,
    TIMEOUT, OLLAMA_BASE_URL, OLLAMA_API_KEY, OLLAMA_MODEL, OLLAMA_TIMEOUT,
    PARALLEL_MAX_WORKERS, get_api_key,
)
from cli_display import console
from agents.cache import _cache_get, _cache_set
from w1.transport import AttemptSeries

logger = logging.getLogger(__name__)

# Streaming bounds (issues #25 and #26).
# The old code passed ``timeout`` straight to ``requests.post(..., stream=True)``.
# In requests that timeout is per read, not a total deadline: a provider that
# trickles one chunk every < timeout seconds can keep a stream alive
# indefinitely, and the generator never closed the upstream response on
# disconnect. Hence two separate bounds, enforced in the streamers below:
#   * total: the whole stream must finish within this many seconds
#     (checked at every chunk boundary, so the worst case is total + idle,
#     the time of one final read that was already in flight);
#   * idle: the per-read timeout handed to requests, so a stalled trickle
#     fails after this many seconds without a chunk, instead of after the
#     old 300 s per-read timeout.
# Defaults preserve the old nominal 300 s total budget while cutting the
# idle allowance to 60 s, which is generous for LLM token gaps (normally
# seconds) but bounds a slow trickle. Callers may override both per call.
STREAM_TOTAL_TIMEOUT = 300
STREAM_IDLE_TIMEOUT = 60

# Stable, generic client-facing streaming error (issue #25). Upstream
# exception text and provider error bodies are never sent to the caller;
# they are only logged, redacted, on the server side.
_STREAM_CLIENT_ERROR = "Upstream streaming failed. Please try again."

_SECRET_PATTERNS = (
    re.compile(r"Bearer\s+[^\s,;]+", re.IGNORECASE),
    re.compile(r"sk-[A-Za-z0-9_-]{4,}"),
    re.compile(r"(api[_-]?key|token|secret|password)\s*[:=]\s*[^\s,&\"]+", re.IGNORECASE),
)


def _redact_secrets(text: str) -> str:
    """Redact credential-like fragments from a log message (best effort)."""
    redacted = text or ""
    for pattern in _SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED]", redacted)
    return redacted[:200]


def _log_stream_error(provider: str, exc: BaseException) -> None:
    """Log a streaming failure for the server side only, redacted."""
    logger.warning(
        "Streaming failed (%s, %s): %s",
        provider,
        type(exc).__name__,
        _redact_secrets(str(exc)),
    )


def _stream_error_event() -> str:
    return f"data: {json.dumps({'error': _STREAM_CLIENT_ERROR})}\n\n"


def _resolve_stream_timeouts(timeout: int, total_timeout=None, idle_timeout=None):
    """Return (total, idle) seconds for a stream call.

    ``timeout`` keeps its old meaning as the nominal budget; explicit
    total/idle overrides win. Idle never exceeds total, so a small total
    (e.g. in tests) still bounds a single read.
    """
    total = total_timeout if total_timeout is not None else (timeout or STREAM_TOTAL_TIMEOUT)
    idle = idle_timeout if idle_timeout is not None else STREAM_IDLE_TIMEOUT
    total = max(1, int(total))
    idle = max(1, min(int(idle), total))
    return total, idle


def _validate_text_input(prompt: str) -> str:
    """Check if prompt appears to be a binary/image read error rather than valid code."""
    if not prompt:
        return ""
    lines = prompt.strip().split('\n')
    header = '\n'.join(lines[:min(5, len(lines))])
    binary_indicators = ["cannot read", "this model does not support image", "image input"]
    for indicator in binary_indicators:
        if indicator in header.lower():
            logger.warning(f"Rejected prompt containing image/binary reference: {indicator}")
            return ""
    return prompt


def _truncate_key(key: str) -> str:
    return f"...{key[-4:]}" if len(key) > 8 else "***"


@contextmanager
def _transport_attempt(series, model_id, payload):
    """Serialize once and send those exact UTF-8 bytes on the opt-in path."""
    if series.observation is None:
        yield {"json": payload}, None
        return
    serialized = json.dumps(payload, allow_nan=False)
    with series.attempt(serialized, model_id) as observed:
        yield {"data": serialized.encode("utf-8")}, observed


def _call_ollama(model_name: str, prompt: str, timeout: int = 0, *, observation=None) -> str:
    """Call Ollama model API (local or cloud via OpenAI-compatible endpoint)."""
    prompt = _validate_text_input(prompt)
    if not prompt:
        return "ERROR: Image files are not supported. Please upload smart contract source code."
    cached = _cache_get(f"ollama:{model_name}", prompt) if observation is None or observation.cache_allowed else None
    if cached is not None:
        if observation is not None:
            payload = ({"model": model_name, "messages": [{"role": "user", "content": prompt}],
                        "stream": False, "temperature": TEMPERATURE} if OLLAMA_API_KEY else
                       {"model": model_name, "prompt": prompt, "stream": False, "temperature": TEMPERATURE})
            observation.cache_hit(cached, json.dumps(payload, allow_nan=False), model_name)
        return cached
    timeout = timeout or OLLAMA_TIMEOUT
    if OLLAMA_API_KEY:
        url = f"{OLLAMA_BASE_URL.rstrip('/')}/api/chat"
        key_suffix = _truncate_key(OLLAMA_API_KEY)
        headers = {
            "Authorization": f"Bearer {OLLAMA_API_KEY}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": model_name,
            "messages": [{"role": "user", "content": prompt}],
            "stream": False,
            "temperature": TEMPERATURE,
        }
        console.log(f"[bold magenta]Ollama Cloud: {model_name} (key: {key_suffix})[/]")
    else:
        url = f"{OLLAMA_BASE_URL.rstrip('/')}/api/generate"
        headers = {}
        payload = {"model": model_name, "prompt": prompt, "stream": False, "temperature": TEMPERATURE}
        console.log(f"[bold magenta]Ollama: {model_name}[/]")
    if observation is not None:
        headers = dict(headers, **{"Content-Type": "application/json"})
    series = AttemptSeries(observation)
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            with _transport_attempt(series, model_name, payload) as (wire, observed):
                resp = requests.post(url, headers=headers, **wire, timeout=timeout)
                if observed is not None:
                    observed.received(resp)
                resp.raise_for_status()
                data = resp.json()
                if 'error' in data:
                    raise Exception(data['error'])
                if OLLAMA_API_KEY:
                    result = data.get("message", {}).get("content", "")
                else:
                    result = data.get("response", "")
                if observed is not None:
                    observed.response(result)
                if observation is None or observation.cache_allowed:
                    _cache_set(f"ollama:{model_name}", prompt, result)
                return result
        except (requests.ConnectionError, requests.Timeout) as e:
            backoff = INITIAL_BACKOFF * (2 ** (attempt - 1))
            logger.warning(f"Ollama connection error (attempt {attempt}/{MAX_RETRIES}) — waiting {backoff:.0f}s...")
            time.sleep(backoff)
        except Exception as e:
            if attempt == MAX_RETRIES:
                raise
            time.sleep(INITIAL_BACKOFF)
    raise Exception(f"Ollama failed after {MAX_RETRIES} attempts")


def _stream_ollama(model_name: str, prompt: str, timeout: int = 300,
                   total_timeout=None, idle_timeout=None, *, observation=None):
    """Generator that yields tokens from Ollama as they arrive (SSE-style).

    Bounded (issue #26): the stream ends with a generic error once the
    total budget is exceeded at a chunk boundary (worst case total + one
    idle read), and a read that stalls longer than ``idle`` raises via
    requests. The upstream response is always closed (finally), including
    when the consumer disconnects and the generator is closed.
    Errors are sanitized (issue #25): the caller only ever sees the
    generic streaming error, never upstream exception text.
    """
    prompt = _validate_text_input(prompt)
    if not prompt:
        yield "data: ERROR: Image files are not supported.\n\n"
        return
    total, idle = _resolve_stream_timeouts(timeout or OLLAMA_TIMEOUT, total_timeout, idle_timeout)
    if OLLAMA_API_KEY:
        url = f"{OLLAMA_BASE_URL.rstrip('/')}/api/chat"
        headers = {
            "Authorization": f"Bearer {OLLAMA_API_KEY}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": model_name,
            "messages": [{"role": "user", "content": prompt}],
            "stream": True,
            "temperature": TEMPERATURE,
        }
    else:
        url = f"{OLLAMA_BASE_URL.rstrip('/')}/api/generate"
        headers = {}
        payload = {"model": model_name, "prompt": prompt, "stream": True, "temperature": TEMPERATURE}
    if observation is not None:
        headers = dict(headers, **{"Content-Type": "application/json"})
    series = AttemptSeries(observation)
    resp = None
    try:
        with _transport_attempt(series, model_name, payload) as (wire, observed):
            resp = requests.post(url, headers=headers, **wire, timeout=idle, stream=True)
            if observed is not None:
                observed.received(resp)
            resp.raise_for_status()
            full = []
            started = time.monotonic()
            for line in resp.iter_lines(decode_unicode=True):
                if time.monotonic() - started > total:
                    if observed is not None:
                        observed.outcome = "timeout"
                    yield _stream_error_event()
                    return
                if not line:
                    continue
                if line.startswith("data: "):
                    line = line[6:]
                try:
                    chunk = json.loads(line)
                except json.JSONDecodeError:
                    continue
                # Check if the model returned an API-level error. The provider
                # text is logged (redacted) only; the caller gets the generic
                # error, never the raw provider body.
                if 'error' in chunk:
                    _log_stream_error("ollama", Exception(str(chunk['error'])))
                    if observed is not None:
                        observed.outcome = "failure"
                    yield _stream_error_event()
                    return
                if OLLAMA_API_KEY:
                    delta = chunk.get("message", {}).get("content", "")
                else:
                    delta = chunk.get("response", "")
                if delta:
                    full.append(delta)
                    if observed is not None:
                        observed.response_chunk(delta)
                    yield f"data: {json.dumps({'token': delta})}\n\n"
                if chunk.get("done"):
                    yield f"data: {json.dumps({'done': True, 'full': ''.join(full)})}\n\n"
                    return
    except Exception as e:
        _log_stream_error("ollama", e)
        yield _stream_error_event()
    finally:
        if resp is not None:
            try:
                resp.close()
            except Exception:
                pass


def _stream_openrouter(model_id: str, prompt: str, timeout: int = 300,
                       total_timeout=None, idle_timeout=None, *, observation=None):
    """Generator that yields tokens from OpenRouter as they arrive (SSE-style).

    Same bounds and sanitization as :func:`_stream_ollama` (issues #26
    and #25): total budget checked at every chunk boundary, per-read
    idle timeout handed to requests, upstream response always closed,
    and the caller only ever sees the generic streaming error.
    """
    from config import OPENROUTER_BASE_URL, get_api_key, TEMPERATURE
    key = get_api_key()
    if not key:
        logger.warning("Streaming failed (openrouter): no API key configured")
        yield _stream_error_event()
        return
    total, idle = _resolve_stream_timeouts(timeout, total_timeout, idle_timeout)
    payload = {"model": model_id, "messages": [{"role": "user", "content": prompt}], "stream": True, "temperature": TEMPERATURE}
    series = AttemptSeries(observation)
    resp = None
    try:
        with _transport_attempt(series, model_id, payload) as (wire, observed):
            resp = requests.post(
                f"{OPENROUTER_BASE_URL}/chat/completions",
                headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
                **wire,
                timeout=idle, stream=True
            )
            if observed is not None:
                observed.received(resp)
            resp.raise_for_status()
            full = []
            started = time.monotonic()
            for line in resp.iter_lines(decode_unicode=True):
                if time.monotonic() - started > total:
                    if observed is not None:
                        observed.outcome = "timeout"
                    yield _stream_error_event()
                    return
                if not line or not line.startswith("data: "):
                    continue
                data_str = line[6:].strip()
                if data_str == "[DONE]":
                    break
                try:
                    chunk = json.loads(data_str)
                except json.JSONDecodeError:
                    continue
                choices = chunk.get("choices", [])
                if not choices:
                    continue
                delta = choices[0].get("delta", {})
                content = delta.get("content", "")
                if content:
                    full.append(content)
                    if observed is not None:
                        observed.response_chunk(content)
                    yield f"data: {json.dumps({'token': content})}\n\n"
            if full:
                yield f"data: {json.dumps({'done': True, 'full': ''.join(full)})}\n\n"
    except Exception as e:
        _log_stream_error("openrouter", e)
        yield _stream_error_event()
    finally:
        if resp is not None:
            try:
                resp.close()
            except Exception:
                pass


def call_model(model_id: str, prompt: str, timeout: int = 0, *, observation=None) -> str:
    try:
        asyncio.get_running_loop()
        logger.warning("call_model() is synchronous — use async_call_model() in async context")
    except RuntimeError:
        pass
    if API_PROVIDER == "ollama":
        return _call_ollama(OLLAMA_MODEL, prompt, timeout,
                            **({"observation": observation} if observation else {}))
    prompt = _validate_text_input(prompt)
    if not prompt:
        return "ERROR: Image files are not supported. Please upload smart contract source code."
    cached = _cache_get(model_id, prompt) if observation is None or observation.cache_allowed else None
    if cached is not None:
        if observation is not None:
            payload = {"model": model_id, "messages": [{"role": "user", "content": prompt}], "temperature": TEMPERATURE}
            observation.cache_hit(cached, json.dumps(payload, allow_nan=False), model_id)
        return cached
    timeout = timeout or TIMEOUT
    current_key = get_api_key()
    # Compute before first use — the log line below references key_suffix.
    key_suffix = _truncate_key(current_key) if current_key else "none"
    info = FREE_MODELS.get(model_id, {})
    ctx = info.get("context", 0)
    console.log(f"[bold cyan]{model_id}[/]  [dim]context: {ctx:,}  key: {key_suffix}[/]")
    payload = {"model": model_id, "messages": [{"role": "user", "content": prompt}], "temperature": TEMPERATURE}
    series = AttemptSeries(observation)
    last_err = None
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            with _transport_attempt(series, model_id, payload) as (wire, observed):
                resp = requests.post(
                    f"{OPENROUTER_BASE_URL}/chat/completions",
                    headers={
                        "Authorization": f"Bearer {current_key}",
                        "Content-Type": "application/json",
                    },
                    **wire,
                    timeout=timeout,
                )
                if observed is not None:
                    observed.received(resp)
                if resp.status_code == 429:
                    backoff = INITIAL_BACKOFF * (2 ** (attempt - 1))
                    console.log(f"[yellow]Rate limit (attempt {attempt}/{MAX_RETRIES}) — waiting {backoff:.0f}s...[/]")
                    time.sleep(backoff)
                    continue
                elif resp.status_code == 402:
                    raise requests.HTTPError("402 Payment Required — API key is invalid or has insufficient credits", response=resp)
                resp.raise_for_status()
                result = resp.json()["choices"][0]["message"]["content"]
                if observed is not None:
                    observed.response(result)
                if observation is None or observation.cache_allowed:
                    _cache_set(model_id, prompt, result)
                return result
        except requests.HTTPError as e:
            if e.response.status_code in (502, 503, 504):
                backoff = INITIAL_BACKOFF * (2 ** (attempt - 1))
                console.log(f"[yellow]{e.response.status_code} (attempt {attempt}/{MAX_RETRIES}) — waiting {backoff:.0f}s...[/]")
                time.sleep(backoff)
                continue
            raise
        except (requests.ConnectionError, requests.Timeout) as e:
            backoff = INITIAL_BACKOFF * (2 ** (attempt - 1))
            logger.warning(f"Connection error (attempt {attempt}/{MAX_RETRIES}) — waiting {backoff:.0f}s...")
            time.sleep(backoff)
            continue
    raise Exception(f"Failed after {MAX_RETRIES} attempts. API key is invalid or rate-limited.")


def call_model_with_fallback(prompt: str, timeout: int = 0, model_chain: Optional[List[str]] = None, *, observation=None) -> str:
    try:
        asyncio.get_running_loop()
        logger.warning("call_model_with_fallback() is synchronous — use async_call_model() in async context")
    except RuntimeError:
        pass
    if model_chain is None:
        model_chain = MODEL_FALLBACK_CHAIN
    last_error = ""
    timeout = timeout or TIMEOUT
    for chain_position, model_key in enumerate(model_chain):
        if model_key not in FREE_MODELS:
            continue
        model_id = FREE_MODELS[model_key]["id"]
        try:
            return call_model(model_id, prompt, timeout,
                              **({"observation": replace(observation, chain_position=chain_position)}
                                 if observation else {}))
        except requests.HTTPError as e:
            last_error = str(e)
            if e.response.status_code == 402:
                logger.warning(f"{model_key}: 402 (payment required) — trying next...")
            elif e.response.status_code == 429:
                logger.info(f"{model_key}: Rate limit — trying next...")
            else:
                logger.warning(f"{model_key} failed: {e} — trying next...")
        except Exception as e:
            last_error = str(e)
            logger.warning(f"{model_key} failed: {e} — trying next...")
    raise Exception(f"All models failed. Last error: {last_error}")


_shared_pool = None
def _get_pool():
    global _shared_pool
    if _shared_pool is None:
        _shared_pool = ThreadPoolExecutor(max_workers=PARALLEL_MAX_WORKERS)
    return _shared_pool

def call_model_parallel(model_id: str, prompt: str, timeout: int = 0, *, observation=None) -> str:
    pool = _get_pool()
    future = pool.submit(call_model, model_id, prompt, timeout,
                         **({"observation": observation} if observation else {}))
    return future.result()


def run_parallel(work_items: List[Dict], *, observation=None) -> List[tuple]:
    results: List[tuple] = []
    with ThreadPoolExecutor(max_workers=PARALLEL_MAX_WORKERS) as executor:
        futures = {}
        for i, item in enumerate(work_items):
            item_observation = item.get("observation", observation)
            future = executor.submit(call_model, item["model_id"], item["prompt"], item.get("timeout", 0),
                                     **({"observation": item_observation} if item_observation else {}))
            futures[future] = item.get("label", item["model_id"])
        for future in as_completed(futures):
            label = futures[future]
            try:
                result = future.result()
                results.append((label, result, None))
            except Exception as e:
                results.append((label, None, str(e)))
    return results


async def async_call_model(model_id: str, prompt: str, timeout: int = 0, *, observation=None) -> str:
    import aiohttp
    if API_PROVIDER == "ollama":
        raise NotImplementedError("Async not supported for Ollama")
    cached = _cache_get(model_id, prompt) if observation is None or observation.cache_allowed else None
    if cached is not None:
        if observation is not None:
            payload = {"model": model_id, "messages": [{"role": "user", "content": prompt}], "temperature": TEMPERATURE}
            observation.cache_hit(cached, json.dumps(payload, allow_nan=False), model_id)
        return cached
    timeout = timeout or TIMEOUT
    info = FREE_MODELS.get(model_id, {})
    current_key = get_api_key()
    payload = {"model": model_id, "messages": [{"role": "user", "content": prompt}], "temperature": TEMPERATURE}
    series = AttemptSeries(observation)
    last_err = None
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            with _transport_attempt(series, model_id, payload) as (wire, observed):
                async with aiohttp.ClientSession() as session:
                    async with session.post(
                        f"{OPENROUTER_BASE_URL}/chat/completions",
                        headers={
                            "Authorization": f"Bearer {current_key}",
                            "Content-Type": "application/json",
                        },
                        **wire,
                        timeout=aiohttp.ClientTimeout(total=timeout),
                    ) as resp:
                        if observed is not None:
                            observed.outcome = "success" if 200 <= resp.status < 300 else "failure"
                        if resp.status == 429:
                            backoff = INITIAL_BACKOFF * (2 ** (attempt - 1))
                            console.log(f"[yellow]Async rate limit (attempt {attempt}/{MAX_RETRIES}) — waiting {backoff:.0f}s...[/]")
                            await asyncio.sleep(backoff)
                            continue
                        elif resp.status == 402:
                            raise aiohttp.ClientResponseError(resp.request_info, resp.history, status=402, message="402 Payment Required — API key is invalid or has insufficient credits")
                        resp.raise_for_status()
                        data = await resp.json()
                        result = data["choices"][0]["message"]["content"]
                        if observed is not None:
                            observed.response(result)
                        if observation is None or observation.cache_allowed:
                            _cache_set(model_id, prompt, result)
                        return result
        except (aiohttp.ClientError, asyncio.TimeoutError) as e:
            backoff = INITIAL_BACKOFF * (2 ** (attempt - 1))
            logger.warning(f"Async connection error (attempt {attempt}/{MAX_RETRIES}) — waiting {backoff:.0f}s...")
            await asyncio.sleep(backoff)
            last_err = str(e)
    raise Exception(f"Async call failed after {MAX_RETRIES} attempts. API key is invalid or rate-limited. Last: {last_err}")


def _call_groq(prompt: str, *, observation=None) -> str:
    from groq import Groq
    from config import GROQ_API_KEY, GROQ_MODEL
    logger.info("Calling Groq (Llama 3)...")
    client_options = {}
    if observation is not None:
        import httpx
        series = AttemptSeries(observation)

        class ObservedClient(httpx.Client):
            def send(self, request, *args, **kwargs):
                # Never alter transport for an unsupported body or consume an
                # SDK streaming response merely to observe it. The W1 caller
                # detects absent/incomplete evidence and holds delivery.
                try:
                    content = request.content.decode("utf-8", errors="strict")
                except (UnicodeError, httpx.RequestNotRead):
                    return super().send(request, *args, **kwargs)
                with series.attempt(content, GROQ_MODEL) as observed:
                    response = super().send(request, *args, **kwargs)
                    observed.received(response)
                    if not kwargs.get("stream", False) and getattr(response, "is_stream_consumed", False):
                        try:
                            observed.response(response.json()["choices"][0]["message"]["content"])
                        except (ValueError, KeyError, IndexError, TypeError):
                            observed.response(response.content)
                    return response

        client_options["http_client"] = ObservedClient()
    client = Groq(api_key=GROQ_API_KEY, **client_options)
    response = client.chat.completions.create(
        model=GROQ_MODEL,
        messages=[{"role": "user", "content": prompt}],
        temperature=TEMPERATURE,
    )
    return response.choices[0].message.content
