"""The ByeDPI strategy tester. Port of ByeDpiStrategyTester.kt and SiteCheckUtils.kt.

Every strategy gets its own ciadpi, so the one serving API requests is left alone.
"""
import concurrent.futures
import http.client
import threading
import urllib.request
from typing import Any, Callable, Dict, List, Optional

from . import api_bypass, byedpi
from .byedpi_strategies import FAST_STRATEGIES, LISTED_STRATEGIES, SITES

MODES = ("fast", "medium", "full")
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
SITE_TIMEOUT = 5.0
CONCURRENT_CHECKS = 20
UNDECLARED_BODY_LIMIT = 1024 * 1024


def strategies_for(mode: str) -> List[str]:
    """The strategies of a mode, without those this platform's ciadpi cannot run."""
    strategies = list(FAST_STRATEGIES)
    if mode != "fast":
        listed = list(LISTED_STRATEGIES)
        if mode == "medium":
            listed = listed[:10]
        strategies = list(dict.fromkeys(strategies + listed))
    return [strategy for strategy in strategies if _runs_here(strategy)]


def _runs_here(strategy: str) -> bool:
    try:
        byedpi.build_args(strategy, byedpi.DEFAULT_SNI)
    except byedpi.ByeDpiError:
        return False
    return True


def check_site(site: str, port: int, timeout: float = SITE_TIMEOUT) -> bool:
    """Whether the whole response arrives through ciadpi: DPI often cuts it off midway."""
    url = site if site.startswith(("http://", "https://")) else "https://" + site
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    opener = urllib.request.build_opener(*api_bypass.byedpi_port_handlers(port))
    try:
        with opener.open(request, timeout=timeout) as response:
            try:
                declared = int(response.headers.get("Content-Length", ""))
            except ValueError:
                declared = 0
            limit = declared if declared > 0 else UNDECLARED_BODY_LIMIT
            received = 0
            try:
                while received < limit:
                    chunk = response.read(min(65536, limit - received))
                    if not chunk:
                        break
                    received += len(chunk)
            except (OSError, http.client.HTTPException):
                pass  # Judged by what arrived.
            return 200 <= response.status < 400 and received >= declared
    except (OSError, http.client.HTTPException, ValueError):  # HTTPError is an OSError.
        return False


def apply_strategy(db, strategy: str) -> None:
    """Keeps a strategy that reached every site. The custom proxy settings stay untouched."""
    byedpi.set_settings(db, flags=strategy)
    api_bypass.set_strategy(api_bypass.STRATEGY_BYEDPI, db)
    api_bypass.set_enabled(True, db)


def _idle() -> Dict[str, Any]:
    return {"running": False, "progress": 0.0, "step": 0, "total": 0, "current_strategy": "",
            "results": []}


class StrategyTester:
    def __init__(self):
        self._lock = threading.Lock()
        self._cancel = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._process = None
        self._state = _idle()

    def state(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self._state, results=list(self._state["results"]))

    def start(self, db, mode: str, on_applied: Optional[Callable[[], None]] = None) -> bool:
        """Starts testing in the background. False when a test is already running."""
        if mode not in MODES:
            raise ValueError(f"Unknown test mode: {mode}")
        with self._lock:
            if self._state["running"]:
                return False
            strategies = strategies_for(mode)
            self._cancel = threading.Event()
            self._state = dict(_idle(), running=True, total=len(strategies))
            self._thread = threading.Thread(
                target=self._run, args=(db, strategies, self._cancel, on_applied),
                name="byedpi-tester", daemon=True)
            self._thread.start()
        return True

    def stop(self, wait: float = 3.0) -> None:
        with self._lock:
            self._cancel.set()
            process, thread = self._process, self._thread
        if process is not None:
            byedpi.stop_process(process)  # Fails the checks that are in flight.
        if thread is not None:
            thread.join(wait)

    def _update(self, **values) -> None:
        with self._lock:
            self._state.update(values)

    def _run(self, db, strategies, cancel, on_applied) -> None:
        try:
            sni = byedpi.get_settings(db)["sni"]
            for index, strategy in enumerate(strategies):
                if cancel.is_set():
                    break
                processed = strategy.replace("{sni}", sni)
                self._update(step=index + 1, current_strategy=processed,
                             progress=index / len(strategies))
                success = self._try(strategy, sni, cancel)
                if cancel.is_set():
                    break
                with self._lock:
                    results = self._state["results"] + [
                        {"strategy": processed, "success": success, "total": len(SITES)}]
                    self._state["results"] = sorted(results, key=lambda r: -r["success"])
                if success == len(SITES):
                    apply_strategy(db, processed)
                    if on_applied is not None:
                        on_applied()
                    break
        finally:
            self._update(running=False, progress=1.0, current_strategy="")

    def _try(self, strategy: str, sni: str, cancel: threading.Event) -> int:
        """How many sites are reachable with the strategy."""
        try:
            args = byedpi.build_args(strategy, sni)
        except byedpi.ByeDpiError:
            return 0
        started = byedpi.start_process(args)
        if started is None:
            return 0
        process, port = started
        with self._lock:
            self._process = process
        try:
            if cancel.is_set():
                return 0
            with concurrent.futures.ThreadPoolExecutor(CONCURRENT_CHECKS) as pool:
                return sum(pool.map(lambda site: check_site(site, port), SITES))
        finally:
            with self._lock:
                self._process = None
            byedpi.stop_process(process)


tester = StrategyTester()
