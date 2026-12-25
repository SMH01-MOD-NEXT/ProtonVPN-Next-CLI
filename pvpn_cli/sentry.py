import copy
import ipaddress
import os
import re
import sys
import time

try:
    import sentry_sdk
    from sentry_sdk.integrations import DidNotEnable
except ImportError:
    # Crash reporting is optional: a build without sentry-sdk must still start.
    sentry_sdk = None
    DidNotEnable = Exception

try:
    # Submodules: `import sentry_sdk` alone does not expose them on every version.
    from sentry_sdk import logger as sentry_logger, metrics as sentry_metrics
except ImportError:
    sentry_logger = sentry_metrics = None

try:
    from sentry_sdk.integrations.flask import FlaskIntegration
except (ImportError, DidNotEnable):
    # Flask only backs the GUI API server; the CLI has to start without it.
    FlaskIntegration = None

# Error Reporting toggles (Android's ErrorReportingScreen) and their defaults.
CONSENT_DEFAULTS = {
    "crash_reports_enabled": True,
    "sentry_non_fatal_enabled": True,
    "sentry_anr_enabled": False,
    "sentry_metrics_enabled": False,
    "sentry_logs_enabled": False,
    "sentry_performance_enabled": False,
    "analytics_enabled": False,
    "sentry_session_replay_enabled": False,
}

# Nothing is sent until the stored choice has been read.
_consent = dict.fromkeys(CONSENT_DEFAULTS, False)

# Marks the log lines written through record_log; anything else the SDK picks up
# on its own (werkzeug access logs carry the API token) is dropped.
LOG_MARKER = "pvpn.log"

SENSITIVE_HEADERS = {"Authorization", "x-pm-uid"}

# Port of Android's utils/PiiScrubber.kt.
_SENSITIVE_KEY = re.compile(
    r"(?i).*(token|authorization|cookie|password|private.?key|preshared.?key|secret|email|username"
    r"|user.?id|session|twofactor|srp|ephemeral|proof|ip.?address|android.?id).*")
_EXACT_SENSITIVE_KEYS = {"code", "uid", "x-pm-uid"}
_CONFIG_MARKERS = ("[interface]", "[peer]", "privatekey", "presharedkey", "publickey",
                   "address", "dns", "allowedips", "endpoint", "jc =", "jmin =")
_IPV6_CANDIDATE = re.compile(
    r"(?<![a-zA-Z0-9])(?:[a-fA-F0-9]{0,4}:){2,}[a-fA-F0-9:.]*(?:%[a-zA-Z0-9]+)?")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EMAIL = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
_BEARER = re.compile(r"(?i)\b(Bearer|Basic)\s+[a-zA-Z0-9._~+/-]+=*")
_KEY_VALUE = re.compile(
    r"(?i)[\"']?\b(accessToken|refreshToken|sessionId|session|captchaToken|token|privateKey"
    r"|presharedKey|pass|password|secret|auth|nonce|wgPrivateKey|wgCertificate|username|user|email"
    r"|UserID|UID|SRPSession|ServerEphemeral|ClientEphemeral|ClientProof|TwoFactorCode)\b[\"']?"
    r"\s*[:=>]+\s*[\"']?([a-zA-Z0-9._\-+=/]{4,})[\"']?")
_QUERY_TOKEN = re.compile(r"(?i)\b(token|sessionId|access_token|refresh_token|captchaToken)=([^&\s]+)")
_URL = re.compile(
    r"(?i)\b(https?://|www\.)[a-zA-Z0-9][a-zA-Z0-9-]{0,61}[a-zA-Z0-9](?:\.[a-zA-Z]{2,})+"
    r"(?::\d+)?(?:/\S*)?")
_LONG_TOKEN = re.compile(r"\b[a-zA-Z0-9._\-+=/]{32,}(?:={1,2})?(?=\s|$)")


def _redact_value(match):
    """Keep the key of a key-value match and hide only its value (group 2)."""
    text = match.group(0)
    return text[:match.start(2) - match.start()] + "[REDACTED]" + text[match.end(2) - match.start():]


def _redact_ipv6(match):
    try:
        ipaddress.ip_address(match.group(0).split("%")[0])
    except ValueError:
        return match.group(0)
    return "[IPv6]"


def scrub_text(text):
    """Remove addresses, credentials and browsing data from free text."""
    if len(text) > 200 or "\n" in text:
        lowered = text.lower()
        if sum(marker in lowered for marker in _CONFIG_MARKERS) >= 3:
            return "[VPN_CONFIG_REDACTED]"
    text = _IPV6_CANDIDATE.sub(_redact_ipv6, text)
    text = _IPV4.sub("[IPv4]", text)
    text = _EMAIL.sub("[EMAIL]", text)
    text = _BEARER.sub("[AUTH_REDACTED]", text)
    text = _KEY_VALUE.sub(_redact_value, text)
    text = _QUERY_TOKEN.sub(_redact_value, text)
    text = _URL.sub("[URL_REDACTED]", text)
    return _LONG_TOKEN.sub("[REDACTED]", text)


def scrub_value(value, depth=0):
    """Recursively redact structured data: sensitive keys and text inside strings."""
    if depth >= 8:
        return "[REDACTED]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return scrub_text(value)
    if isinstance(value, dict):
        return {
            key: ("[REDACTED]" if isinstance(key, str)
                  and (key.lower() in _EXACT_SENSITIVE_KEYS or _SENSITIVE_KEY.match(key))
                  else scrub_value(item, depth + 1))
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        # Also limit huge lists like server lists
        if len(value) > 100:
            return ["[LIST_TOO_LARGE_REDACTED]"]
        return [scrub_value(item, depth + 1) for item in value]
    return "[REDACTED]"  # Never stringify an unknown object that may hold credentials.


# Exceptions that represent normal user/OS driven termination, not defects.
IGNORED_EXCEPTIONS = (KeyboardInterrupt, SystemExit, BrokenPipeError)

def load_consent(get_setting):
    """Apply the stored toggles; `get_setting(key, default)` returns "true"/"false".

    When they cannot be read everything stays off, so a database error never
    reports a user who opted out.
    """
    try:
        values = {key: get_setting(key, "true" if default else "false") == "true"
                  for key, default in CONSENT_DEFAULTS.items()}
    except Exception:
        _set_consent(dict.fromkeys(CONSENT_DEFAULTS, False))
        raise
    _set_consent(values)


def _set_consent(values):
    _consent.update(values)
    if sentry_sdk is None:
        return
    try:
        # Session tracking is a client option, so a changed toggle is written there.
        sentry_sdk.get_client().options["auto_session_tracking"] = _consent["analytics_enabled"]
    except Exception:
        pass


def _is_crash(event):
    """Android's SentryEvent.isCrashed: some exception was not handled."""
    values = (event.get("exception") or {}).get("values") or []
    return any((value.get("mechanism") or {}).get("handled") is False for value in values)


def _scrub_event(event):
    for exception in (event.get("exception") or {}).get("values") or []:
        if isinstance(exception.get("value"), str):
            exception["value"] = scrub_text(exception["value"])
        for frame in (exception.get("stacktrace") or {}).get("frames") or []:
            frame.pop("vars", None)

    if isinstance(event.get("message"), str):
        event["message"] = scrub_text(event["message"])
    logentry = event.get("logentry")
    if logentry:
        for field in ("message", "formatted", "params"):
            if field in logentry:
                logentry[field] = scrub_value(logentry[field])
    if "extra" in event:
        event["extra"] = scrub_value(event["extra"])

    request = event.get("request")
    if request:
        headers = request.get("headers") or {}
        hidden = {header.lower() for header in SENSITIVE_HEADERS}
        for name in list(headers):
            if name.lower() in hidden:
                headers[name] = "[REDACTED]"
        if "data" in request:
            request["data"] = scrub_value(request["data"])
        for field in ("url", "query_string"):
            if isinstance(request.get(field), str):
                request[field] = scrub_text(request[field])

    # Breadcrumbs belong to analytics; drop the ones recorded before opting out.
    if not _consent["analytics_enabled"]:
        event.pop("breadcrumbs", None)
    elif "breadcrumbs" in event:
        for crumb in event["breadcrumbs"].get("values", []):
            _scrub_breadcrumb(crumb)
    return event


def _scrub_breadcrumb(crumb):
    if isinstance(crumb.get("message"), str):
        crumb["message"] = scrub_text(crumb["message"])
    if "data" in crumb:
        crumb["data"] = scrub_value(crumb["data"])
    return crumb


def before_send(event, hint):
    """Sentry hook to filter events before sending."""
    # Drop user-initiated interruptions (Ctrl+C, closed pipe, clean exit).
    # These were reported as errors CLI-8 / CLI-9 / CLI-A but are expected behaviour.
    exc_info = hint.get("exc_info") if hint else None
    if exc_info and isinstance(exc_info[1], IGNORED_EXCEPTIONS):
        return None

    toggle = "crash_reports_enabled" if _is_crash(event) else "sentry_non_fatal_enabled"
    if not _consent[toggle]:
        return None
    return _scrub_event(event)


def before_breadcrumb(crumb, hint):
    if not _consent["analytics_enabled"]:
        return None
    return _scrub_breadcrumb(crumb)


def traces_sampler(sampling_context):
    return 1.0 if _consent["sentry_performance_enabled"] else 0.0


def before_send_transaction(event, hint):
    """sentry-sdk 2.x: the sampled transaction, checked again in case of an opt-out."""
    if not _consent["sentry_performance_enabled"]:
        return None
    if isinstance(event.get("transaction"), str):
        event["transaction"] = scrub_text(event["transaction"])
    for span in event.get("spans") or []:
        if isinstance(span.get("description"), str):
            span["description"] = scrub_text(span["description"])
        if "data" in span:
            span["data"] = scrub_value(span["data"])
    return _scrub_event(event)


def before_send_span(span, hint):
    """sentry-sdk 3.x streams spans; they can be altered here but not dropped."""
    if isinstance(span.get("name"), str):
        span["name"] = scrub_text(span["name"])
    if "attributes" in span:
        span["attributes"] = scrub_value(span["attributes"])
    return span


def before_send_log(log, hint):
    if not _consent["sentry_logs_enabled"] or not (log.get("attributes") or {}).get(LOG_MARKER):
        return None
    log["body"] = scrub_text(log["body"])
    return log


def before_send_metric(metric, hint):
    return metric if _metrics_enabled() else None


def _metrics_enabled():
    # ProtonLogger.recordCount needs analytics, the SDK needs the metrics toggle.
    return _consent["analytics_enabled"] and _consent["sentry_metrics_enabled"]


def record_log(level, message):
    """ProtonLogger parity: warnings and errors need the logs toggle, routine lines analytics too."""
    if sentry_logger is None or not _consent["sentry_logs_enabled"]:
        return
    if level == "info" and not _consent["analytics_enabled"]:
        return
    try:
        getattr(sentry_logger, level)(scrub_text(message), attributes={LOG_MARKER: True})
    except Exception:
        pass  # Telemetry must never break the operation it describes.


def record_count(name):
    if sentry_metrics is None or not _metrics_enabled():
        return
    try:
        sentry_metrics.count(name, 1)
    except Exception:
        pass


def record_outcome(operation, error=None, started_at=None, failure="error"):
    """The metrics and log line Android records when an operation finishes.

    `started_at` is a time.monotonic() value; latency is recorded on success only.
    """
    if error is not None:
        record_count(f"{operation}_{failure}")
        record_log("error", f"{operation} failed: {error}")
        return
    if started_at is not None and sentry_metrics is not None and _metrics_enabled():
        try:
            sentry_metrics.distribution(
                f"{operation}_latency", (time.monotonic() - started_at) * 1000, unit="millisecond")
        except Exception:
            pass
    record_count(f"{operation}_success")
    record_log("info", f"{operation} succeeded")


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


def telemetry_options(supported):
    """Hooks and switches behind the toggles that this SDK version understands."""
    wanted = {
        "auto_session_tracking": _consent["analytics_enabled"],
        # The default is the host name, which is often the user's own name.
        "server_name": "pvpn-next",
        "send_client_reports": False,
        "before_send_transaction": before_send_transaction,
        "before_send_span": before_send_span,
        "enable_logs": True,
        "before_send_log": before_send_log,
        "before_send_metric": before_send_metric,
    }
    options = {name: value for name, value in wanted.items() if name in (supported or {})}
    if "before_send_transaction" in options:
        # 2.x sends whole transactions, and warns when given a span hook.
        options.pop("before_send_span", None)
    return options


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
        before_breadcrumb=before_breadcrumb,
        traces_sampler=traces_sampler,
        # The desktop app passes its own release so CLI reports match its build.
        release=os.environ.get("PVPN_SENTRY_RELEASE") or "1.0.0",
    )
    supported = _supported_options()
    options.update(privacy_options(supported))
    options.update(telemetry_options(supported))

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
