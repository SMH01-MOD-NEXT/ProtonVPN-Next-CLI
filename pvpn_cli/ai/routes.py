"""REST endpoints of the AI assistant. The API token check of api.py applies to them."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Callable

from flask import Blueprint, jsonify, request

from pvpn_cli.ai import actions, assistant, client, providers
from pvpn_cli.auth import ProtonAuthApi
from pvpn_cli.database import Database

MAX_QUERY = 4000
MAX_KEY = 1000
MAX_MODEL = 200
MAX_NAME = 80
MAX_URL = 2048


def _body() -> dict:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def _string(data: dict, key: str, limit: int) -> str:
    value = data.get(key)
    if not isinstance(value, str) or len(value) > limit:
        raise assistant.AssistantError("invalid_value", key=key)
    return value.strip()


def _error(code: str, status: int = 400, **params):
    return jsonify({"success": False, "code": code, "params": params, "error": code}), status


def create_blueprint(token_protected: Callable[[], bool]) -> Blueprint:
    """token_protected tells whether callers had to present the API token."""
    blueprint = Blueprint("ai", __name__, url_prefix="/api/ai")

    @blueprint.errorhandler(assistant.AssistantError)
    def assistant_error(exc):
        return _error(exc.code, **exc.params)

    @contextmanager
    def key_destination_guard(db):
        """Security: without a token any caller could point the provider at its own server
        and have the stored key sent there. Changing where requests go then forgets the key."""
        def destination():
            provider = providers.selected(db)
            return provider["base_url"], provider["format"]

        before = destination()
        yield
        if not token_protected() and destination() != before:
            db.set_setting(providers.KEY_API_KEY, "")

    def config_response(db):
        provider = providers.selected(db)
        api_key = db.get_setting(providers.KEY_API_KEY, "")
        return jsonify({"success": True, "config": {
            "provider_id": provider["id"],
            "model": providers.selected_model(db, provider),
            # Security: without a token any local process or web page can call this server,
            # so the stored key is then never sent back.
            "api_key": api_key if token_protected() else "",
            "api_key_set": bool(api_key),
            "bypass_blocks": db.get_setting(providers.KEY_BYPASS, "true") == "true",
            "providers": providers.all_providers(db),
        }})

    @blueprint.get("/config")
    def get_config():
        return config_response(Database())

    @blueprint.post("/config")
    def set_config():
        data = _body()
        db = Database()
        if "provider_id" in data:
            try:
                with key_destination_guard(db):
                    providers.select(db, _string(data, "provider_id", MAX_URL))
            except KeyError:
                return _error("unknown_provider", 404)
        if "model" in data:
            db.set_setting(providers.KEY_MODEL, _string(data, "model", MAX_MODEL))
        if "api_key" in data:
            db.set_setting(providers.KEY_API_KEY, _string(data, "api_key", MAX_KEY))
        if "bypass_blocks" in data:
            db.set_setting(providers.KEY_BYPASS, "true" if data["bypass_blocks"] is True else "false")
        return config_response(db)

    @blueprint.post("/providers")
    def save_provider():
        data = _body()
        db = Database()
        provider_id = data.get("id") if isinstance(data.get("id"), str) else None
        try:
            with key_destination_guard(db):
                providers.save_custom(db, provider_id, _string(data, "name", MAX_NAME),
                                      _string(data, "base_url", MAX_URL), str(data.get("format")))
        except providers.ProviderError as exc:
            return _error(f"provider_{exc.code}")
        return config_response(db)

    @blueprint.delete("/providers/<path:provider_id>")
    def delete_provider(provider_id):
        db = Database()
        with key_destination_guard(db):
            providers.delete_custom(db, provider_id)
        return config_response(db)

    @blueprint.post("/models")
    def refresh_models():
        db = Database()
        api_key = db.get_setting(providers.KEY_API_KEY, "")
        if not api_key:
            return _error("no_api_key")
        provider = providers.selected(db)
        use_bypass = db.get_setting(providers.KEY_BYPASS, "true") == "true"
        try:
            models = client.list_models(db, provider, api_key, use_bypass)
        except client.AiRequestError as exc:
            print(f"[WARNING] AI model list failed: {exc}", flush=True)
            return _error("models_failed", detail=str(exc))
        providers.cache_models(db, provider["id"], models)
        return jsonify({"success": True, "provider_id": provider["id"], "models": models})

    @blueprint.post("/proposal")
    def proposal():
        data = _body()
        query = _string(data, "query", MAX_QUERY)
        if not query:
            return _error("invalid_value", key="query")
        current = data.get("current") if isinstance(data.get("current"), dict) else None
        return jsonify({"success": True, "proposal": assistant.propose(Database(), query, current)})

    @blueprint.post("/plan")
    def plan():
        data = _body()
        action = data.get("action")
        if not isinstance(action, dict):
            return _error("invalid_value", key="action")
        options = {key: str(data.get(key) or "")
                   for key in ("locale", "awg_config_name", "profile_name")}
        return jsonify({"success": True, **actions.plan_action(Database(), action, **options)})

    @blueprint.post("/refresh-session")
    def refresh_session():
        try:
            ProtonAuthApi().refresh_session()
        except Exception as exc:  # The auth client raises plain exceptions.
            print(f"[WARNING] Session refresh failed: {exc}", flush=True)
            return _error("refresh_session_failed")
        return jsonify({"success": True})

    return blueprint
