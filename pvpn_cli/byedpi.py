"""ByeDPI (ciadpi), the local SOCKS5 proxy behind the ByeDPI API bypass.

Port of ByeDpiManager.kt and ShellUtils.kt. Android runs ciadpi inside the app over
JNI; here it is a child process of whichever pvpn process needs it, listening on a
free loopback port.

Security notes:
- ciadpi listens on 0.0.0.0 by default. It is always started on 127.0.0.1, and the
  stored flags cannot override that.
- The flags can come from a restored backup, so they are validated before every
  start: nothing that reads or writes files, daemonises or changes the listener.
- ciadpi takes SS_PLUGIN_OPTIONS and SS_LOCAL_PORT instead of its arguments, so it
  does not inherit the environment.
- Only the bundled binary is run, and as nobody when pvpn itself is root.
"""
import atexit
import ctypes
import os
import queue
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from .cli.config import get_base_dir

DEFAULT_FLAGS = "-s1 -d1"
DEFAULT_SNI = "google.com"
# Setting keys, same names as SettingsManager.kt.
KEY_FLAGS = "byedpi_flags"
KEY_SNI = "byedpi_sni"
MAX_FLAGS_LENGTH = 4096
MAX_SNI_LENGTH = 253

LISTEN_HOST = "127.0.0.1"
# Waiting ends as soon as ciadpi listens. The Windows build first tries to register
# as a service, which can take seconds to fail (10 s under wine).
START_TIMEOUT = 15.0 if os.name == "nt" else 2.0
# TCP MD5 signatures (-S) exist in the Linux build only.
MD5SIG_AVAILABLE = sys.platform.startswith("linux")
NOBODY = 65534

# ciadpi's option table (main.c) at the pinned revision: long name, letter, takes a value.
_OPTIONS = (
    ("daemon", "D", False), ("pidfile", "w", True), ("no-domain", "N", False),
    ("no-ipv6", "X", False), ("no-udp", "U", False), ("help", "h", False),
    ("version", "v", False), ("ip", "i", True), ("port", "p", True),
    ("transparent", "E", False), ("conn-ip", "I", True), ("buf-size", "b", True),
    ("max-conn", "c", True), ("debug", "x", True), ("tfo", "F", False), ("auto", "A", True),
    ("auto-mode", "L", True), ("cache-ttl", "u", True), ("timeout", "T", True),
    ("copy", "B", True), ("cache-file", "y", True), ("proto", "K", True), ("hosts", "H", True),
    ("pf", "V", True), ("round", "R", True), ("split", "s", True), ("disorder", "d", True),
    ("oob", "o", True), ("disoob", "q", True), ("fake", "f", True), ("md5sig", "S", False),
    ("fake-sni", "n", True), ("ttl", "t", True), ("fake-data", "l", True),
    ("fake-offset", "O", True), ("fake-tls-mod", "Q", True), ("oob-data", "e", True),
    ("mod-http", "M", True), ("tlsrec", "r", True), ("tlsminor", "m", True),
    ("udp-fake", "a", True), ("def-ttl", "g", True), ("wait-send", "Z", False),
    ("await-int", "W", True), ("drop-sack", "Y", False), ("protect-path", "P", True),
    ("ipset", "j", True), ("connect-to", "C", True), ("comment", "#", True),
    ("cache-merge", "/", True),
)
_TAKES_VALUE = {letter: takes_value for _, letter, takes_value in _OPTIONS}
# Daemon mode, pid file, listen address and port, transparent mode, cache file (read
# and written) and the unix socket that receives the sockets' descriptors.
_FORBIDDEN = frozenset("DwipEyP")
# Without the leading ":" these read a file; the fake data would then be sent out.
_INLINE_ONLY = frozenset("lHj")


class ByeDpiError(ValueError):
    """Flags that ciadpi must not be started with."""


# ------------------------------------------------------------------ settings

def get_settings(db) -> Dict[str, str]:
    flags = db.get_setting(KEY_FLAGS, None)
    sni = db.get_setting(KEY_SNI, None)
    return {
        "flags": DEFAULT_FLAGS if flags is None else str(flags),
        "sni": DEFAULT_SNI if sni is None else str(sni),
    }


def set_settings(db, flags=None, sni=None) -> None:
    """Stores what the user typed, like Android. Values left as None are kept."""
    for key, value, limit in ((KEY_FLAGS, flags, MAX_FLAGS_LENGTH), (KEY_SNI, sni, MAX_SNI_LENGTH)):
        if value is None:
            continue
        if not isinstance(value, str):
            raise ByeDpiError("ByeDPI settings must be text")
        if len(value) > limit:
            raise ByeDpiError("The ByeDPI setting is too long")
        db.set_setting(key, value)


# ----------------------------------------------------------------- arguments

def _is_space(char: str) -> bool:
    # Java's Character.isWhitespace: str.isspace() without NEL and the no-break spaces.
    return char.isspace() and char not in "\x85\xa0\u2007\u202f"


def shell_split(text: str) -> List[str]:
    """ShellUtils.shellSplit: quotes group, a backslash only escapes the closing quote."""
    tokens: List[str] = []
    current: List[str] = []
    quote = ""
    escaping = False
    closed_at = None
    for index, char in enumerate(text):
        if escaping:
            current.append(char)
            escaping = False
        elif char == "\\" and quote:
            if text[index + 1:index + 2] == quote:
                escaping = True
            else:
                current.append(char)
        elif quote and char == quote:
            quote = ""
            closed_at = index
        elif not quote and char in "\"'":
            quote = char
        elif not quote and _is_space(char):
            if current or closed_at == index - 1:
                tokens.append("".join(current))
                current = []
        else:
            current.append(char)
    if current or closed_at == len(text) - 1:
        tokens.append("".join(current))
    return tokens


def _check_option(letter: str) -> None:
    if letter not in _TAKES_VALUE:
        raise ByeDpiError(f"Unknown ByeDPI option: -{letter}")
    if letter in _FORBIDDEN:
        raise ByeDpiError(f"This ByeDPI option is not allowed: -{letter}")
    if letter == "S" and not MD5SIG_AVAILABLE:
        raise ByeDpiError("The ByeDPI option -S only works on Linux")


def _check_value(letter: str, value: str) -> None:
    if letter in _INLINE_ONLY and not value.startswith(":"):
        raise ByeDpiError(f'The value of -{letter} has to start with ":"; files are not read')


def _next_value(tokens: List[str], index: int, letter: str) -> str:
    if index >= len(tokens):
        raise ByeDpiError(f"The ByeDPI option -{letter} needs a value")
    value = tokens[index]
    # ciadpi parses parts of its command line twice (-B), so a value that looks like an
    # option is refused. Negative numbers are ordinary values.
    if value.startswith("-") and not value[1:2].isdigit():
        raise ByeDpiError(f"The ByeDPI option -{letter} needs a value")
    return value


def validate_flags(tokens: List[str]) -> None:
    """Walks the arguments the way getopt_long does and refuses anything unsafe."""
    index = 0
    while index < len(tokens):
        token = tokens[index]
        index += 1
        if "\0" in token or token == "--":
            raise ByeDpiError("Invalid ByeDPI flags")
        if token.startswith("--"):
            name, separator, value = token[2:].partition("=")
            matches = ([o for o in _OPTIONS if o[0] == name]
                       or [o for o in _OPTIONS if o[0].startswith(name)])
            if len(matches) != 1:
                raise ByeDpiError(f"Unknown ByeDPI option: --{name}")
            _, letter, takes_value = matches[0]
            _check_option(letter)
            if takes_value:
                if not separator:
                    value = _next_value(tokens, index, letter)
                    index += 1
                _check_value(letter, value)
            elif separator:
                raise ByeDpiError(f"The ByeDPI option --{name} takes no value")
        elif token.startswith("-"):
            for position in range(1, len(token)):
                letter = token[position]
                _check_option(letter)
                if _TAKES_VALUE[letter]:
                    value = token[position + 1:]
                    if not value:
                        value = _next_value(tokens, index, letter)
                        index += 1
                    _check_value(letter, value)
                    break


def build_args(flags: str, sni: str) -> List[str]:
    """The stored flags as arguments, with the SNI filled in. Raises ByeDpiError."""
    if len(flags) > MAX_FLAGS_LENGTH or len(sni) > MAX_SNI_LENGTH:
        raise ByeDpiError("The ByeDPI setting is too long")
    tokens = shell_split(flags.replace("{sni}", sni))
    validate_flags(tokens)
    return tokens


def settings_error(db) -> Optional[str]:
    """Why the stored flags cannot be used, or None."""
    settings = get_settings(db)
    try:
        build_args(settings["flags"], settings["sni"])
    except ByeDpiError as exc:
        return str(exc)
    return None


# ------------------------------------------------------------------- process

def binary_path() -> str:
    name = "ciadpi.exe" if os.name == "nt" else "ciadpi"
    return os.path.join(get_base_dir(), "engine", name)


def is_available() -> bool:
    return os.path.isfile(binary_path())


def _warn(message: str) -> None:
    print(f"[BYEDPI] {message}", file=sys.stderr, flush=True)


def _parent_death_hook():
    """Linux: has the kernel kill ciadpi when pvpn goes away, however it goes."""
    if not sys.platform.startswith("linux"):
        return None
    prctl = ctypes.CDLL(None).prctl  # Looked up before forking.
    parent = os.getpid()

    def arm():
        prctl(1, signal.SIGKILL)  # PR_SET_PDEATHSIG
        if os.getppid() != parent:
            os._exit(1)

    return arm


_job_handle = None


def _bind_to_this_process(process: subprocess.Popen) -> None:
    """Windows has no parent-death signal: a job object closes ciadpi with us instead.

    The job's only handle is ours, so it closes however this process ends, and
    that kills every process in the job.
    """
    global _job_handle
    from ctypes import wintypes

    class BasicLimits(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong),
                    ("PerJobUserTimeLimit", ctypes.c_longlong),
                    ("LimitFlags", wintypes.DWORD),
                    ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t),
                    ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t),
                    ("PriorityClass", wintypes.DWORD),
                    ("SchedulingClass", wintypes.DWORD)]

    class ExtendedLimits(ctypes.Structure):
        _fields_ = [("Basic", BasicLimits),
                    ("IoCounters", ctypes.c_ulonglong * 6),
                    ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t),
                    ("PeakJobMemoryUsed", ctypes.c_size_t)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                                 ctypes.c_void_p, wintypes.DWORD]
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    if _job_handle is None:
        job = kernel32.CreateJobObjectW(None, None)
        limits = ExtendedLimits()
        limits.Basic.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        # 9 is JobObjectExtendedLimitInformation.
        if not job or not kernel32.SetInformationJobObject(job, 9, ctypes.byref(limits),
                                                           ctypes.sizeof(limits)):
            if job:
                kernel32.CloseHandle(job)
            _warn("ciadpi may outlive pvpn if pvpn is killed")
            return
        _job_handle = job
    if not kernel32.AssignProcessToJobObject(_job_handle, int(process._handle)):
        _warn("ciadpi may outlive pvpn if pvpn is killed")


def _memory_copy(path: str) -> int:
    """An anonymous executable copy, reachable after giving up root.

    nobody cannot enter a PyInstaller extraction directory or a private home.
    """
    try:
        # With vm.memfd_noexec=1 the copy could not be run without MFD_EXEC, which
        # os has no constant for.
        descriptor = os.memfd_create("ciadpi", os.MFD_CLOEXEC | 0x0010)
    except OSError:  # Kernels before 6.3 reject the flag and do not need it.
        descriptor = os.memfd_create("ciadpi")
    try:
        with open(path, "rb") as source, open(descriptor, "wb", closefd=False) as target:
            shutil.copyfileobj(source, target)
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _popen(command: List[str]) -> subprocess.Popen:
    options: Dict[str, Any] = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL,
                               "stderr": subprocess.DEVNULL}
    if os.name == "nt":
        options["env"] = {key: value for key, value in os.environ.items()
                          if key.upper() not in ("SS_PLUGIN_OPTIONS", "SS_LOCAL_PORT",
                                                 "POSIXLY_CORRECT")}
        options["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
        process = subprocess.Popen(command, **options)
        _bind_to_this_process(process)
        return process
    options.update(env={}, cwd="/", preexec_fn=_parent_death_hook())
    if os.geteuid() != 0:
        return subprocess.Popen(command, **options)
    descriptor = _memory_copy(command[0])
    try:
        return subprocess.Popen(command, executable=f"/proc/self/fd/{descriptor}",
                                pass_fds=(descriptor,), user=NOBODY, group=NOBODY,
                                extra_groups=[], **options)
    finally:
        os.close(descriptor)


class _Spawner:
    """Starts every ciadpi from one long-lived thread.

    The parent-death signal fires when the *thread* that forked exits, and requests
    are served by short-lived ones.
    """

    def __init__(self):
        self._jobs: queue.Queue = queue.Queue()
        self._thread = None
        self._lock = threading.Lock()

    def popen(self, command: List[str]) -> subprocess.Popen:
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._run, name="byedpi-spawner",
                                                daemon=True)
                self._thread.start()
        reply: queue.Queue = queue.Queue(1)
        self._jobs.put((command, reply))
        result = reply.get()
        if isinstance(result, BaseException):
            raise result
        return result

    def _run(self):
        while True:
            command, reply = self._jobs.get()
            try:
                reply.put(_popen(command))
            except BaseException as exc:  # Handed to the caller.
                reply.put(exc)


_spawner = _Spawner()


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind((LISTEN_HOST, 0))
        return probe.getsockname()[1]


def _wait_listening(process: subprocess.Popen, port: int) -> bool:
    deadline = time.monotonic() + START_TIMEOUT
    while time.monotonic() < deadline and process.poll() is None:
        try:
            with socket.create_connection((LISTEN_HOST, port), 0.2):
                pass
        except OSError:
            time.sleep(0.02)
            continue
        # Had somebody else taken the port, ciadpi would be exiting by now.
        time.sleep(0.05)
        return process.poll() is None
    return False


def stop_process(process: subprocess.Popen) -> None:
    if process.poll() is None:
        process.terminate()
    try:
        process.wait(timeout=1)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3)


def start_process(args: List[str]) -> Optional[Tuple[subprocess.Popen, int]]:
    """Starts ciadpi with validated arguments. Returns (process, port) once it listens."""
    for _ in range(2):  # The free port may be taken before ciadpi binds it.
        port = _free_port()
        command = [binary_path(), "--ip", LISTEN_HOST, "--port", str(port), *args]
        try:
            process = _spawner.popen(command)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            _warn(f"ciadpi could not be started: {exc}")
            return None
        if _wait_listening(process, port):
            return process, port
        stop_process(process)
    _warn("ciadpi did not start listening; check the flags")
    return None


# ------------------------------------------------------------------- manager

_lock = threading.RLock()
_running: Optional[Dict[str, Any]] = None


def ensure_running(db) -> Optional[int]:
    """Port of a ciadpi running with the stored flags, or None when it cannot run."""
    global _running
    settings = get_settings(db)
    try:
        args = build_args(settings["flags"], settings["sni"])
    except ByeDpiError as exc:
        _warn(f"{exc}. Connecting directly.")
        stop()
        return None
    with _lock:
        if (_running is not None and _running["args"] == args and _running["owner"] == os.getpid()
                and _running["process"].poll() is None):
            return _running["port"]
        stop()
        if not is_available():
            return None
        started = start_process(args)
        if started is None:
            return None
        process, port = started
        _running = {"process": process, "port": port, "args": args, "owner": os.getpid()}
        return port


def is_alive(port: int) -> bool:
    with _lock:
        return (_running is not None and _running["port"] == port
                and _running["process"].poll() is None)


def stop() -> None:
    global _running
    with _lock:
        running, _running = _running, None
    # A forked copy of this process must not take the original's proxy down.
    if running is not None and running["owner"] == os.getpid():
        stop_process(running["process"])


atexit.register(stop)


def proxy_settings(port: int) -> Dict[str, Any]:
    """The running ciadpi in the shape of the custom proxy settings.

    resolve: ciadpi would look names up with the system resolver, so they are resolved
    by pvpn over encrypted DNS and only addresses are handed to it.
    """
    return {"type": "socks", "host": LISTEN_HOST, "port": port, "username": "", "password": "",
            "resolve": True}
