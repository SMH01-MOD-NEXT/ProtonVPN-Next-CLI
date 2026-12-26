"""AI providers of the assistant (AiProvider.kt, AiProviderConfig.kt, AiProviderRepository.kt)."""

from __future__ import annotations

import json
import re
import urllib.parse
from typing import Any, Dict, List, Optional

FORMAT_OPENAI = "openai"
FORMAT_ANTHROPIC = "anthropic"
FORMAT_GEMINI = "gemini"
# A user-defined provider is described by one base URL, which only these formats allow.
CUSTOM_FORMATS = (FORMAT_OPENAI, FORMAT_ANTHROPIC)

KEY_PROVIDER = "ai_provider"
KEY_MODEL = "ai_model"
KEY_API_KEY = "ai_api_key"
KEY_BYPASS = "ai_bypass_blocks"
KEY_CUSTOM = "ai_custom_providers"
CUSTOM_PREFIX = "custom:"

DEFAULT_PROVIDER_ID = "openai"
BUILT_IN = (
    ("openai", "OpenAI", "https://api.openai.com/v1/chat/completions", FORMAT_OPENAI,
     ("gpt-5.6-sol", "gpt-5.6-terra", "gpt-5.6-luna", "o1-preview")),
    ("gemini", "Google Gemini", "https://generativelanguage.googleapis.com/v1beta", FORMAT_GEMINI,
     ("gemini-3.6-flash", "gemini-3.5-flash-lite", "gemini-3.1-pro")),
    ("anthropic", "Anthropic Claude", "https://api.anthropic.com/v1/messages", FORMAT_ANTHROPIC,
     ("claude-opus-5", "claude-fable-5", "claude-sonnet-5")),
    ("deepseek", "DeepSeek", "https://api.deepseek.com/chat/completions", FORMAT_OPENAI,
     ("deepseek-v4-pro", "deepseek-v4-flash")),
)

_ENDPOINT_SUFFIXES = ("/chat/completions", "/messages", "/models", "/completions")


class ProviderError(ValueError):
    """A provider form field is invalid; `code` is "name" or "url"."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _provider(provider_id, name, base_url, fmt, models, custom) -> Dict[str, Any]:
    return {"id": provider_id, "name": name, "base_url": base_url, "format": fmt,
            "models": list(models), "custom": custom}


def built_in_providers() -> List[Dict[str, Any]]:
    return [_provider(*entry, custom=False) for entry in BUILT_IN]


def _clean_models(models: Any) -> List[str]:
    if not isinstance(models, list):
        return []
    return list(dict.fromkeys(m.strip() for m in models if isinstance(m, str) and m.strip()))


def decode_custom(raw: Optional[str]) -> List[Dict[str, Any]]:
    try:
        entries = json.loads(raw or "[]")
    except ValueError:
        return []
    providers = []
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        provider_id = str(entry.get("id") or "")
        name = str(entry.get("name") or "").strip()
        base_url = str(entry.get("baseUrl") or "").strip()
        if not provider_id.startswith(CUSTOM_PREFIX) or not name or not base_url:
            continue
        fmt = str(entry.get("format") or "").strip().lower()
        providers.append(_provider(provider_id, name, base_url,
                                   fmt if fmt in CUSTOM_FORMATS else FORMAT_OPENAI,
                                   _clean_models(entry.get("models")), True))
    return providers


def _store_custom(db, providers: List[Dict[str, Any]]) -> None:
    # Same JSON shape as SettingsManager.aiCustomProviders.
    db.set_setting(KEY_CUSTOM, json.dumps([
        {"id": p["id"], "name": p["name"], "baseUrl": p["base_url"],
         "format": p["format"], "models": p["models"]}
        for p in providers
    ]))


def custom_providers(db) -> List[Dict[str, Any]]:
    return decode_custom(db.get_setting(KEY_CUSTOM, ""))


def all_providers(db) -> List[Dict[str, Any]]:
    return built_in_providers() + custom_providers(db)


def selected(db) -> Dict[str, Any]:
    """The chosen provider, or the default one when it no longer exists."""
    wanted = db.get_setting(KEY_PROVIDER, DEFAULT_PROVIDER_ID)
    return next((p for p in all_providers(db) if p["id"] == wanted), built_in_providers()[0])


def default_model(provider: Dict[str, Any]) -> str:
    return provider["models"][0] if provider["models"] else ""


def selected_model(db, provider: Dict[str, Any]) -> str:
    return (db.get_setting(KEY_MODEL, "") or "").strip() or default_model(provider)


def select(db, provider_id: str) -> Dict[str, Any]:
    """Switch provider; like Android the model falls back to the provider's default."""
    provider = next((p for p in all_providers(db) if p["id"] == provider_id), None)
    if provider is None:
        raise KeyError(provider_id)
    db.set_setting(KEY_PROVIDER, provider["id"])
    db.set_setting(KEY_MODEL, default_model(provider))
    return provider


def new_id(name: str, existing) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "provider"
    candidate = CUSTOM_PREFIX + slug
    number = 2
    while candidate in existing:
        candidate = f"{CUSTOM_PREFIX}{slug}-{number}"
        number += 1
    return candidate


def is_valid_base_url(value: str) -> bool:
    """An absolute http(s) URL whose host has a dot, as AiEndpoints.isValidBaseUrl requires."""
    text = (value or "").strip()
    if any(char.isspace() or ord(char) < 32 for char in text):
        return False
    try:
        parts = urllib.parse.urlsplit(text)
        parts.port  # Raises for a port that is not a number.
    except ValueError:
        return False
    return parts.scheme.lower() in ("http", "https") and "." in (parts.hostname or "")


def save_custom(db, provider_id: Optional[str], name: str, base_url: str, fmt: str) -> Dict[str, Any]:
    """Adds or edits a user-defined provider and selects it."""
    name = (name or "").strip()
    base_url = (base_url or "").strip()
    if not name:
        raise ProviderError("name")
    if not is_valid_base_url(base_url):
        raise ProviderError("url")
    existing = custom_providers(db)
    current = next((p for p in existing if p["id"] == provider_id), None)
    provider = _provider(
        current["id"] if current else new_id(name, {p["id"] for p in existing}),
        name, base_url, fmt if fmt in CUSTOM_FORMATS else FORMAT_OPENAI,
        current["models"] if current else [], True,
    )
    if current:
        _store_custom(db, [provider if p["id"] == provider["id"] else p for p in existing])
    else:
        _store_custom(db, existing + [provider])
    db.set_setting(KEY_PROVIDER, provider["id"])
    if (db.get_setting(KEY_MODEL, "") or "") not in provider["models"]:
        db.set_setting(KEY_MODEL, default_model(provider))
    return provider


def cache_models(db, provider_id: str, models: List[str]) -> None:
    """Keeps the discovered models of a custom provider so they can be picked offline."""
    existing = custom_providers(db)
    if any(p["id"] == provider_id for p in existing):
        _store_custom(db, [dict(p, models=_clean_models(models)) if p["id"] == provider_id else p
                           for p in existing])


def delete_custom(db, provider_id: str) -> None:
    _store_custom(db, [p for p in custom_providers(db) if p["id"] != provider_id])
    if db.get_setting(KEY_PROVIDER, DEFAULT_PROVIDER_ID) == provider_id:
        select(db, DEFAULT_PROVIDER_ID)


# ------------------------------------------------------------------ endpoints

def api_root(base_url: str) -> str:
    """The base URL without a known endpoint path."""
    trimmed = base_url.strip().rstrip("/")
    for suffix in _ENDPOINT_SUFFIXES:
        if trimmed.lower().endswith(suffix):
            return trimmed[: -len(suffix)].rstrip("/")
    return trimmed


def _with_suffix(base_url: str, suffix: str) -> str:
    trimmed = base_url.strip().rstrip("/")
    return trimmed if trimmed.lower().endswith(suffix) else api_root(trimmed) + suffix


def chat_url(provider: Dict[str, Any], model: str) -> str:
    if provider["format"] == FORMAT_ANTHROPIC:
        return _with_suffix(provider["base_url"], "/messages")
    if provider["format"] == FORMAT_GEMINI:
        return (f"{api_root(provider['base_url'])}/models/"
                f"{urllib.parse.quote(model, safe='')}:generateContent")
    return _with_suffix(provider["base_url"], "/chat/completions")


def models_url(provider: Dict[str, Any]) -> str:
    return api_root(provider["base_url"]) + "/models"


def parse_model_list(fmt: str, payload: Any) -> List[str]:
    entries = payload.get("models" if fmt == FORMAT_GEMINI else "data") if isinstance(payload, dict) else None
    found = set()
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        model = entry.get("id") or entry.get("name")
        if isinstance(model, str):
            model = model.strip()
            if model.startswith("models/"):
                model = model[len("models/"):]
            if model:
                found.add(model)
    return sorted(found)
