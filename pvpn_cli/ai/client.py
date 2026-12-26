"""HTTPS calls to the selected AI provider (AiClient.kt).

Security notes:
- The API key is only sent in request headers that urllib does not carry over to a redirect
  target, so a redirecting endpoint cannot collect it. Gemini's key goes in x-goog-api-key
  rather than the query string Android uses, which keeps it out of URLs.
- Errors carry a status code or an exception type, never a URL, header or response body.
"""

from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.request
from typing import Any, Dict, List

from pvpn_cli import api_bypass
from pvpn_cli.ai import providers

TIMEOUT = 60
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
ANTHROPIC_VERSION = "2023-06-01"
USER_AGENT = "ProtonVPN-Next"


class AiRequestError(Exception):
    pass


def _request(provider: Dict[str, Any], url: str, api_key: str, body: Any = None) -> urllib.request.Request:
    data = None if body is None else json.dumps(body).encode("utf-8")
    request = urllib.request.Request(url, data=data, method="GET" if data is None else "POST")
    request.add_header("User-Agent", USER_AGENT)
    request.add_header("Accept", "application/json")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    if provider["format"] == providers.FORMAT_ANTHROPIC:
        request.add_unredirected_header("x-api-key", api_key)
        request.add_header("anthropic-version", ANTHROPIC_VERSION)
    elif provider["format"] == providers.FORMAT_GEMINI:
        request.add_unredirected_header("x-goog-api-key", api_key)
    else:
        request.add_unredirected_header("Authorization", f"Bearer {api_key}")
    return request


def _send(db, request: urllib.request.Request, use_bypass: bool) -> Any:
    # "Bypass AI blocks" only changes the route when the custom proxy strategy is set up.
    handlers = api_bypass.custom_proxy_handlers(db) if use_bypass else []
    # ByeDPI takes every request while it is the active bypass, with or without that switch.
    handlers = handlers or api_bypass.byedpi_handlers(db)
    try:
        with urllib.request.build_opener(*handlers).open(request, timeout=TIMEOUT) as response:
            body = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise AiRequestError(f"HTTP {exc.code}") from None
    except (OSError, http.client.HTTPException, ValueError) as exc:  # URLError is an OSError.
        raise AiRequestError(type(exc).__name__) from None
    if len(body) > MAX_RESPONSE_BYTES:
        raise AiRequestError("response too large")
    try:
        return json.loads(body.decode("utf-8"))
    except ValueError:
        raise AiRequestError("response is not JSON") from None


def query(db, provider: Dict[str, Any], model: str, api_key: str, system_prompt: str,
          user_query: str, use_bypass: bool) -> str:
    """Returns the model's text answer."""
    fmt = provider["format"]
    if fmt == providers.FORMAT_GEMINI:
        body = {
            "contents": [{"parts": [{"text": f"System: {system_prompt}\n\nUser: {user_query}"}]}],
            "generationConfig": {"responseMimeType": "application/json"},
        }
    elif fmt == providers.FORMAT_ANTHROPIC:
        body = {"model": model, "max_tokens": 1024, "system": system_prompt,
                "messages": [{"role": "user", "content": user_query}]}
    else:
        body = {"model": model,
                "messages": [{"role": "system", "content": system_prompt},
                             {"role": "user", "content": user_query}],
                "response_format": {"type": "json_object"}}
    reply = _send(db, _request(provider, providers.chat_url(provider, model), api_key, body), use_bypass)
    try:
        if fmt == providers.FORMAT_GEMINI:
            text = reply["candidates"][0]["content"]["parts"][0]["text"]
        elif fmt == providers.FORMAT_ANTHROPIC:
            text = reply["content"][0]["text"]
        else:
            text = reply["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        raise AiRequestError("unexpected response shape") from None
    if not isinstance(text, str):
        raise AiRequestError("unexpected response shape")
    return text


def list_models(db, provider: Dict[str, Any], api_key: str, use_bypass: bool) -> List[str]:
    reply = _send(db, _request(provider, providers.models_url(provider), api_key), use_bypass)
    models = providers.parse_model_list(provider["format"], reply)
    if not models:
        raise AiRequestError("no models")
    return models
