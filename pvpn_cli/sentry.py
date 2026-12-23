import copy
import os
import sys

try:
    import sentry_sdk
    from sentry_sdk.integrations import DidNotEnable
except ImportError:
    # Crash reporting is optional: a build without sentry-sdk must still start.
    sentry_sdk = None
    DidNotEnable = Exception

try:
    from sentry_sdk.integrations.flask import FlaskIntegration
except (ImportError, DidNotEnable):
    # Flask only backs the GUI API server; the CLI has to start without it.
    FlaskIntegration = None

SENSITIVE_KEYS = {
    "AccessToken", "RefreshToken", "Password", "password",
    "ClientProof", "ClientEphemeral", "ServerEphemeral",
    "TwoFactorCode", "code", "wg_private_key"
}

SENSITIVE_HEADERS = {"Authorization", "x-pm-uid"}

def scrub_data(data):
    """Recursively redact sensitive keys from dictionaries/lists."""
    if isinstance(data, dict):
        return {
            k: ("[REDACTED]" if k in SENSITIVE_KEYS else scrub_data(v))
            for k, v in data.items()
        }
    elif isinstance(data, list):
        # Also limit huge lists like server lists
        if len(data) > 100:
            return ["[LIST_TOO_LARGE_REDACTED]"]
        return [scrub_data(item) for item in data]
    return data

# Exceptions that represent normal user/OS driven termination, not defects.
IGNORED_EXCEPTIONS = (KeyboardInterrupt, SystemExit, BrokenPipeError)

def before_send(event, hint):
    """Sentry hook to filter events before sending."""
    # Drop user-initiated interruptions (Ctrl+C, closed pipe, clean exit).
    # These were reported as errors CLI-8 / CLI-9 / CLI-A but are expected behaviour.
    exc_info = hint.get("exc_info") if hint else None
    if exc_info and isinstance(exc_info[1], IGNORED_EXCEPTIONS):
        return None

    # Scrub headers in request
    request = event.get("request")
    if request and "headers" in request:
        headers = request["headers"]
        for h in SENSITIVE_HEADERS:
            if h in headers:
                headers[h] = "[REDACTED]"
            # Case insensitive check for headers
            for k in list(headers.keys()):
                if k.lower() == h.lower():
                    headers[k] = "[REDACTED]"

    # Scrub extra data and breadcrumbs
    if "breadcrumbs" in event:
        for bc in event["breadcrumbs"].get("values", []):
            if "data" in bc:
                bc["data"] = scrub_data(bc["data"])

    # Scrub body if present
    if request and "data" in request:
        request["data"] = scrub_data(request["data"])

    return event

# What sentry-sdk 3.x may collect on its own. Its defaults include cookies,
# headers, query strings and every local variable of each stack frame, and local
# variables here hold session tokens, passwords and private keys. Keep it all off.
PRIVATE_DATA_COLLECTION = {
    "user_info": False,
    "http_bodies": [],
    "cookies": {"mode": "off"},
    "http_headers": {"request": {"mode": "off"}},
    "url_query_params": {"mode": "off"},
    "stack_frame_variables": False,
}


def _supported_options():
    """Option names the installed sentry-sdk accepts, or None if unknown."""
    try:
        from sentry_sdk.consts import DEFAULT_OPTIONS
    except Exception:
        return None
    return DEFAULT_OPTIONS


def privacy_options(supported):
    """Options that disable automatic PII collection for this SDK version.

    sentry-sdk 2.x takes send_default_pii=False. sentry-sdk 3.x dropped that
    option in favour of data_collection and raises TypeError on unknown options.
    """
    if not supported:
        return {}
    if "send_default_pii" in supported:
        options = {"send_default_pii": False}
        # 2.x still sends stack locals and request bodies by default (Nix
        # builds take 2.x from nixpkgs), so switch those off as well.
        extra = {"include_local_variables": False, "max_request_body_size": "never"}
        options.update({k: v for k, v in extra.items() if k in supported})
        return options
    if "data_collection" in supported:
        return {"data_collection": copy.deepcopy(PRIVATE_DATA_COLLECTION)}
    return {}


def init_sentry(dsn=None):
    if not dsn:
        dsn = "https://96860d53cda2f7921ea1e3c91750d17b@o4511097624199168.ingest.de.sentry.io/4511723918196816"

    # Disable Sentry in dev if desired, but user specifically asked for it.
    # We can check environment variable to skip it if needed.
    if os.environ.get("PVPN_DISABLE_SENTRY") == "1":
        return False

    if sentry_sdk is None:
        return False

    options = dict(
        dsn=dsn,
        integrations=[FlaskIntegration()] if FlaskIntegration else [],
        before_send=before_send,
        traces_sample_rate=0.1, # 10% for performance monitoring
        # The desktop app passes its own release so CLI reports match its build.
        release=os.environ.get("PVPN_SENTRY_RELEASE") or "1.0.0",
    )
    options.update(privacy_options(_supported_options()))

    try:
        sentry_sdk.init(**options)
    except Exception as e:
        # Crash reporting must never take the app down with it: an SDK update
        # that rejects an option used to kill the backend before it started.
        print(f"[WARNING] Crash reporting disabled: {e}", file=sys.stderr)
        return False
    return True


def capture_exception(error):
    """Report a handled exception; a no-op when crash reporting is unavailable."""
    if sentry_sdk is None:
        return None
    try:
        return sentry_sdk.capture_exception(error)
    except Exception:
        return None
