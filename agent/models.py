"""The AI provider, in one place. Everything specific to it lives here, so supporting a new
model or another provider means editing this file (plus the `model` default in action.yml,
which a test keeps equal to DEFAULT). The rest of the agent only sees these names:

    DEFAULT          model used when REVIEW_MODEL is unset
    PRICES           USD per million tokens (in, out)
    cost(model, i, o)  -> (USD, model it was priced as); unknown models are priced as DEFAULT
    valid(model)     True if `model` looks like an id this provider accepts
    needs_key(model) False for a local model (no API key involved)
    short_prompt(model) True for a local model: it gets the shorter review instructions
    api_key()        the key from REVIEW_API_KEY (the action sets it), or None
    client(model)    an SDK client for the review calls (or the Ollama address for a local model)
    call(...)        one schema-constrained call -> (text, stop, (tokens_in, tokens_out))
    describe(e)      a short log line for a failed call (never the key)

Testing only (M8.4): a model id "ollama:<name>" (e.g. "ollama:qwen2.5-coder:3b") runs on a local
Ollama server instead: free, no key, standard library only. OLLAMA_HOST sets its address
(default http://localhost:11434), REVIEW_LOCAL_CTX its context window (default 16384 tokens),
REVIEW_LOCAL_MAX_TOKENS its answer cap (default 1024: real answers stay under ~400 tokens; past
that a small model is looping, and stopping early saves minutes per failed call).
"""
import json
import os
import re
import threading
import time
import types
import urllib.error
import urllib.request

KEY_ENV = "REVIEW_API_KEY"
LOCAL_KEY_ENV = "ANTHROPIC_API_KEY"  # also read, so local eval runs work with the SDK's usual name
DEFAULT = "claude-sonnet-5-5"
PRICES = {"claude-sonnet-5-5": (2.0, 10.0), "claude-opus-5-5": (4.0, 20.0),
          "claude-haiku-5-5": (0.10, 0.50), "claude-fable-5-2": (8.0, 40.0)}
_ID = re.compile(r"^claude-[a-z0-9][a-z0-9.-]{0,60}$")
LOCAL_PREFIX = "ollama:"
_LOCAL_ID = re.compile(r"^ollama:[A-Za-z0-9][A-Za-z0-9._:/-]{0,80}$")  # tags can be upper case: q3_K_M
LOCAL_TIMEOUT = 600.0  # seconds; a small model on a laptop can take minutes per call
_LOCAL_LOCK = threading.Lock()  # one local call at a time: parallel ones would only queue (and use more RAM)


class LocalError(Exception):
    """A local-model call failed; the message is already a clear one-line explanation."""


def is_local(model):
    return model.startswith(LOCAL_PREFIX)


def valid(model):
    return bool(_ID.match(model) or _LOCAL_ID.match(model))


def needs_key(model):
    return not is_local(model)


def short_prompt(model):
    return is_local(model)


def cost(model, tokens_in, tokens_out):
    if is_local(model):
        return 0.0, model  # runs on this machine: free
    priced_as = model if model in PRICES else DEFAULT
    pin, pout = PRICES[priced_as]
    return round(tokens_in * pin / 1e6 + tokens_out * pout / 1e6, 2), priced_as


def api_key():
    return os.environ.get(KEY_ENV) or os.environ.get(LOCAL_KEY_ENV) or None


def client(model=None):
    if model and is_local(model):
        host = (os.environ.get("OLLAMA_HOST") or "http://localhost:11434").strip().rstrip("/")
        if "://" not in host:  # Ollama itself accepts a bare "host:port"
            host = "http://" + host
        return types.SimpleNamespace(ollama=host)
    import anthropic
    return anthropic.Anthropic(api_key=api_key(), timeout=90.0, max_retries=2)


def _env_int(name, default, low):
    try:
        return max(low, int(os.environ.get(name) or default))
    except ValueError:
        return default


def _local_ctx():
    return _env_int("REVIEW_LOCAL_CTX", 16384, 2048)


def _local_max_tokens(max_tokens):
    return min(max_tokens, _env_int("REVIEW_LOCAL_MAX_TOKENS", 1024, 256))


def _call_ollama(host, model, system, user, schema, max_tokens):
    name = model[len(LOCAL_PREFIX):]
    body = {
        "model": name,
        "stream": False,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        "format": schema,  # Ollama constrains the reply to this JSON schema
        # num_ctx: Ollama's default window is small and would silently cut the prompt.
        # use_mmap: read the weights from disk as needed. Ollama sometimes turns it off when it
        # guesses the model won't fit the GPU, then copies the whole model into RAM: on an 8 GB Mac
        # that spike alone hit critical memory pressure.
        "options": {"num_ctx": _local_ctx(), "temperature": 0, "num_predict": _local_max_tokens(max_tokens),
                    "use_mmap": True},
    }
    req = urllib.request.Request(host + "/api/chat", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with _LOCAL_LOCK:
        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=LOCAL_TIMEOUT) as r:
                resp = json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            try:
                detail = json.loads(e.read().decode()).get("error", "")
            except Exception:
                detail = ""
            if e.code == 404 and "not found" in detail:
                raise LocalError(f"Ollama model {name!r} not found - run: ollama pull {name}") from None
            raise LocalError(f"Ollama error {e.code} at {host}: {detail[:300]}") from None
        except urllib.error.URLError as e:
            if isinstance(e.reason, TimeoutError):
                raise LocalError(f"Ollama at {host} took over {LOCAL_TIMEOUT:.0f}s - timed out") from None
            raise LocalError(f"Ollama not reachable at {host} - is the app running?") from None
        except TimeoutError:
            raise LocalError(f"Ollama at {host} took over {LOCAL_TIMEOUT:.0f}s - timed out") from None
        secs = time.monotonic() - t0
    tin, tout = resp.get("prompt_eval_count", 0), resp.get("eval_count", 0)
    print(f"[llm] local {name}: {secs:.1f}s, {tout / secs if secs else 0:.1f} tokens/s")
    reason = resp.get("done_reason") or "stop"
    stop = {"stop": "end", "length": "cut"}.get(reason, reason)
    return (resp.get("message") or {}).get("content", ""), stop, (tin, tout)


def call(client, model, system, user, schema, max_tokens):
    """stop is "end" (finished), "cut" (hit max_tokens) or the provider's own reason
    (e.g. "refusal"). API errors raise; the caller logs describe(e)."""
    if is_local(model):
        return _call_ollama(client.ollama, model, system, user, schema, max_tokens)
    resp = client.messages.create(
        model=model,
        max_tokens=max_tokens,
        system=system,
        # Decoding is constrained to this schema: the reply can only be this JSON shape.
        output_config={"format": {"type": "json_schema", "schema": schema}},
        messages=[{"role": "user", "content": user}],
    )
    stop = {"end_turn": "end", "max_tokens": "cut"}.get(resp.stop_reason, resp.stop_reason)
    text = "".join(b.text for b in resp.content if b.type == "text")
    return text, stop, (resp.usage.input_tokens, resp.usage.output_tokens)


def describe(e):
    if isinstance(e, LocalError):
        return str(e)
    status = getattr(e, "status_code", None)
    body = getattr(e, "body", None)
    detail = (body.get("error") or {}).get("message", "") if isinstance(body, dict) else ""
    return f"{type(e).__name__} status={status} {detail[:300]}"
