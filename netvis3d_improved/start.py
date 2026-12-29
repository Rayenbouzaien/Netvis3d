#!/usr/bin/env python3
"""
NetVis3D — Automated Launcher with persistent logging
======================================================
All output is saved to logs/:
  startup.log  pip.log  tests.log  server.log

Usage:
  python start.py               # full setup + launch
  python start.py --skip-tests  # faster startup, skip pytest
  python start.py --no-browser  # don't auto-open browser
  python start.py --force       # skip admin/root prompt
  python start.py --help
"""
from __future__ import annotations
import argparse, datetime, json, logging, os, platform, shutil, signal
import subprocess, sys, threading, time, traceback, webbrowser
from pathlib import Path

# ── Paths ──────────────────────────────────────────────────────────────────────
ROOT         = Path(__file__).parent.resolve()
VENV         = ROOT / ".venv"
LOGS_DIR     = ROOT / "logs"
REQUIREMENTS = ROOT / "requirements.txt"
ENV_FILE     = ROOT / ".env"
ENV_EXAMPLE  = ROOT / ".env.example"
IS_WIN       = platform.system() == "Windows"

if IS_WIN:
    VENV_PY  = VENV / "Scripts" / "python.exe"
else:
    VENV_PY  = VENV / "bin" / "python"

LOGS_DIR.mkdir(exist_ok=True)
STARTUP_LOG = LOGS_DIR / "startup.log"
PIP_LOG     = LOGS_DIR / "pip.log"
TESTS_LOG   = LOGS_DIR / "tests.log"
SERVER_LOG  = LOGS_DIR / "server.log"
SNIFFER_LOG = LOGS_DIR / "sniffer.log"

# ── Python version constants ───────────────────────────────────────────────────
PY_MIN = (3, 11)   # minimum supported
PY_MAX = (3, 14)   # maximum tested (inclusive)
PY_CUR = sys.version_info[:2]

# ── Logger ────────────────────────────────────────────────────────────────────
def _build_logger() -> logging.Logger:
    log = logging.getLogger("netvis3d.start")
    log.setLevel(logging.DEBUG)
    log.handlers.clear()
    fh = logging.FileHandler(STARTUP_LOG, mode="a", encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(logging.Formatter(
        fmt="%(asctime)s  %(levelname)-8s  %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    ))
    log.addHandler(fh)
    return log

_log = _build_logger()

# ── Colours ───────────────────────────────────────────────────────────────────
CYAN="\033[96m"; GREEN="\033[92m"; YELLOW="\033[93m"
RED="\033[91m";  BOLD="\033[1m";   DIM="\033[2m";  RESET="\033[0m"

def _tty() -> bool:
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR")

def c(text, *codes) -> str:
    return ("".join(codes) + text + RESET) if _tty() else text

def _emit(sym, col, lbl, msg, lvl):
    print(c(f"  {sym}  {msg}", col))
    _log.log(lvl, f"[{lbl}] {msg}")

def ok(m):   _emit("✓", GREEN,  "OK",   m, logging.INFO)
def warn(m): _emit("⚠", YELLOW, "WARN", m, logging.WARNING)
def err(m):  _emit("✗", RED,    "ERR",  m, logging.ERROR)
def info(m): _emit("·", DIM,    "INFO", m, logging.INFO)

def step(n, msg):
    print(c(f"\n[{n}] {msg}", CYAN, BOLD))
    _log.info("─" * 55)
    _log.info(f"STEP {n}: {msg}")

def banner():
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print()
    print(c("  ╔══════════════════════════════════════════╗", CYAN))
    print(c("  ║  ", CYAN) + c("NetVis3D", CYAN, BOLD) +
          c(" — HTTP/JSON Network Analyser", CYAN) + c("  ║", CYAN))
    print(c("  ╚══════════════════════════════════════════╝", CYAN))
    print()
    print(c(f"  Logs → {LOGS_DIR.relative_to(ROOT)}/", DIM))
    print()
    for line in [
        "=" * 55,
        f"NetVis3D launcher started  {ts}",
        f"Python   : {sys.version.split()[0]}  ({'.'.join(map(str, PY_CUR))})",
        f"Platform : {platform.platform()}",
        f"Root     : {ROOT}",
        f"Log dir  : {LOGS_DIR}",
        "=" * 55,
    ]:
        _log.info(line)


# ── Python version check ───────────────────────────────────────────────────────
def check_python_version() -> None:
    """
    Detect incompatible Python versions BEFORE attempting pip install,
    and clean up any broken venv left from a previous failed attempt.

    Root cause logged in startup.log / pip.log:
      pydantic-core < 2.11 uses PyO3 ≤ 0.21.1, which caps at Python 3.12.
      On Python 3.14 it tries to compile from Rust source and fails with:
        'error: the configured Python interpreter version (3.14) is
         newer than PyO3's maximum supported version (3.12)'

    Fix applied in requirements.txt:
      pydantic >= 2.11.0  →  pydantic-core with PyO3 ≥ 0.24 (cp314 wheels).
    """
    ver_str = f"Python {PY_CUR[0]}.{PY_CUR[1]}"
    _log.info(f"Python version check: {ver_str}  min={PY_MIN}  max={PY_MAX}")

    # ── Too old ────────────────────────────────────────────────────────────
    if PY_CUR < PY_MIN:
        err(f"Python {PY_CUR[0]}.{PY_CUR[1]} is too old.")
        err(f"NetVis3D requires Python {PY_MIN[0]}.{PY_MIN[1]} or newer.")
        _log.error(f"Python too old: {PY_CUR}")
        sys.exit(1)

    # ── Python 3.13 / 3.14 — warn and clean broken venv ──────────────────
    if PY_CUR >= (3, 13):
        print(c(
            f"\n  ℹ  Detected {ver_str}. "
            "Requirements have been updated for Python 3.14 compatibility.",
            CYAN
        ))
        _log.info(f"Python {PY_CUR} detected — using pydantic >= 2.11 (cp314 wheels)")

        # If a venv exists from a PREVIOUS failed attempt (broken pydantic-core),
        # delete it so pip starts fresh with the corrected requirements.
        if VENV.exists() and not _venv_has_pydantic_ok():
            warn(
                "Existing .venv has an incompatible pydantic-core build. "
                "Deleting and recreating…"
            )
            _log.warning(f"Removing broken venv at {VENV}")
            shutil.rmtree(VENV, ignore_errors=True)
            ok("Broken .venv removed — will create a fresh one.")

    # ── Beyond tested range ────────────────────────────────────────────────
    if PY_CUR > PY_MAX:
        warn(
            f"{ver_str} is beyond the tested range (3.11 – 3.14). "
            "Things may work, but are not guaranteed."
        )
        _log.warning(f"Python {PY_CUR} is beyond tested range {PY_MAX}")


def _venv_has_pydantic_ok() -> bool:
    """
    Return True if the existing venv already has a working pydantic-core
    (version >= 2.27, which ships cp314 wheels).
    Returns False if pydantic-core is missing, old, or broken.
    """
    try:
        result = subprocess.run(
            [str(VENV_PY), "-c",
             "import pydantic_core; v=pydantic_core.__version__; "
             "parts=list(map(int,v.split('.')[:2])); "
             "exit(0 if parts>=[2,27] else 1)"],
            capture_output=True, timeout=10,
        )
        ok_flag = result.returncode == 0
        _log.info(f"Existing venv pydantic-core check: {'OK' if ok_flag else 'BAD/OLD'}")
        return ok_flag
    except Exception as exc:
        _log.info(f"Could not check existing pydantic-core: {exc}")
        return False


# ── Tail helper ───────────────────────────────────────────────────────────────
def _tail(path: Path, n: int = 25) -> None:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        tail  = lines[-n:] if len(lines) > n else lines
        print()
        print(c(f"  ─── last {len(tail)} lines of {path.name} ───", YELLOW))
        for line in tail:
            print(c(f"  │ {line}", RED))
        print(c(f"  ─── full log: {path} ───", YELLOW))
        print()
    except Exception:
        pass


# ── Generic subprocess runner ────────────────────────────────────────────────
def _run(cmd, log_path: Path, label: str, env=None, check=True):
    _log.info(f"[{label}] CMD: {' '.join(str(a) for a in cmd)}")
    _log.info(f"[{label}] output → {log_path}")

    with open(log_path, "a", encoding="utf-8", errors="replace") as lf:
        sep = "=" * 55
        lf.write(f"\n{sep}\n[{datetime.datetime.now():%Y-%m-%d %H:%M:%S}] {label}\n")
        lf.write(f"CMD: {' '.join(str(a) for a in cmd)}\n{sep}\n")
        lf.flush()

        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            cwd=str(ROOT), env=env or os.environ.copy(),
            text=True, encoding="utf-8", errors="replace", bufsize=1,
        )
        for line in proc.stdout:
            lf.write(line); lf.flush()
            stripped = line.rstrip()
            if stripped:
                _log.debug(f"  [{label}] {stripped}")
        proc.wait()
        lf.write(f"\n[exit code: {proc.returncode}]\n")

    if check and proc.returncode != 0:
        err(f"{label} failed with exit code {proc.returncode}")
        err(f"Full output saved → {log_path}")
        _log.error(f"[{label}] FAILED (exit {proc.returncode})")
        _tail(log_path, n=30)
        raise RuntimeError(f"{label} failed — see {log_path}")

    return proc.returncode


# ── Background log streamer ───────────────────────────────────────────────────
def _stream(proc: subprocess.Popen, log_path: Path, label: str) -> None:
    try:
        with open(log_path, "a", encoding="utf-8", errors="replace") as lf:
            sep = "=" * 55
            lf.write(f"\n{sep}\n[{datetime.datetime.now():%Y-%m-%d %H:%M:%S}]"
                     f" {label} started (pid={proc.pid})\n{sep}\n")
            lf.flush()
            for line in proc.stdout:
                lf.write(line); lf.flush()
                stripped = line.rstrip()
                if stripped:
                    _log.debug(f"[{label}] {stripped}")
    except Exception as exc:
        _log.warning(f"[{label}] streamer stopped: {exc}")


# ── Admin check ───────────────────────────────────────────────────────────────
def is_admin() -> bool:
    if IS_WIN:
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0


def ensure_admin(args) -> None:
    admin = is_admin()
    _log.info(f"Admin/root privileges: {admin}")
    if admin:
        ok("Running with administrator / root privileges"); return

    warn("Not running as administrator / root.")
    info("Live packet capture requires elevated privileges.")
    _log.warning("Not admin — capture may fail")

    if IS_WIN:
        info("Attempting UAC elevation…")
        try:
            import ctypes
            params = " ".join(f'"{a}"' for a in sys.argv)
            ret = ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, params, str(ROOT), 1)
            if ret > 32:
                _log.info("UAC elevation launched — exiting launcher process")
                sys.exit(0)
        except Exception as exc:
            _log.warning(f"UAC elevation failed: {exc}")
        warn("Could not auto-elevate. Right-click → 'Run as administrator'.")
    else:
        warn("Re-run with:  sudo python start.py")

    if not args.force:
        ans = input(c("\n  Continue without admin rights? [y/N]: ", YELLOW)).strip().lower()
        if ans != "y":
            _log.info("User chose not to continue without admin")
            sys.exit(0)
    print()


# ── Step 1 — venv ─────────────────────────────────────────────────────────────
def setup_venv() -> None:
    _log.info(f"Venv path: {VENV}")
    if VENV_PY.exists():
        ok("Virtual environment already exists"); return
    info("Creating virtual environment…")
    try:
        subprocess.run(
            [sys.executable, "-m", "venv", str(VENV)],
            capture_output=True, text=True, check=True,
        )
        ok("Virtual environment created")
        _log.info("Venv created OK")
    except subprocess.CalledProcessError as exc:
        _log.error(f"Venv creation failed:\nSTDOUT: {exc.stdout}\nSTDERR: {exc.stderr}")
        err("Failed to create virtual environment")
        err(exc.stderr.strip() if exc.stderr else "(no stderr)")
        raise RuntimeError("Virtual environment creation failed")


# ── Step 2 — deps ─────────────────────────────────────────────────────────────
def install_deps() -> None:
    info(f"Installing dependencies… (full output → {PIP_LOG.name})")
    env = {**os.environ, "PYTHONPATH": str(ROOT), "PIP_NO_COLOR": "1"}
    _run(
        cmd=[str(VENV_PY), "-m", "pip", "install",
             "-r", str(REQUIREMENTS),
             "--disable-pip-version-check", "-v"],
        log_path=PIP_LOG, label="pip", env=env, check=True,
    )
    ok("All dependencies installed")


# ── Step 3 — .env ─────────────────────────────────────────────────────────────
def _read_env() -> dict[str, str]:
    cfg: dict[str, str] = {}
    path = ENV_EXAMPLE if not ENV_FILE.exists() else ENV_FILE
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, _, v = line.partition("=")
                cfg[k.strip()] = v.strip()
    return cfg

def _write_env(cfg: dict[str, str]) -> None:
    ENV_FILE.write_text("\n".join(f"{k}={v}" for k, v in cfg.items()) + "\n",
                        encoding="utf-8")

def _list_interfaces() -> list[str]:
    try:
        r = subprocess.run(
            [str(VENV_PY), "-c",
             "from scapy.all import get_if_list; [print(i) for i in get_if_list()]"],
            capture_output=True, text=True, timeout=10,
            cwd=str(ROOT), env={**os.environ, "PYTHONPATH": str(ROOT)},
        )
        if r.returncode != 0:
            _log.warning(f"Interface listing error: {r.stderr.strip()}")
        return [l.strip() for l in r.stdout.splitlines() if l.strip()]
    except Exception as exc:
        _log.warning(f"Could not list interfaces: {exc}")
        return []

def setup_env() -> None:
    _log.info(f"Checking .env: {ENV_FILE}")
    if ENV_FILE.exists():
        ok(".env file found"); return

    warn(".env not found — first-time setup.")
    _log.info("Interactive .env setup started")
    cfg = _read_env()

    print(c("  Available network interfaces:", CYAN))
    ifaces = _list_interfaces()
    if ifaces:
        for i, iface in enumerate(ifaces, 1):
            print(f"    {c(str(i), BOLD)}. {iface}")
        _log.info(f"Interfaces: {ifaces}")
    else:
        warn("Could not list interfaces (Npcap/libpcap may not be installed).")
    print()

    iface = input(c("  CAPTURE_INTERFACE", BOLD) + " (Enter = auto-detect): ").strip()
    cfg["CAPTURE_INTERFACE"] = iface
    _log.info(f"CAPTURE_INTERFACE='{iface or '(auto)'}'")

    default_f = cfg.get("CAPTURE_FILTER", "tcp port 80 or tcp port 8080")
    filt = input(c("  CAPTURE_FILTER", BOLD) + f" [{default_f}]: ").strip()
    if filt: cfg["CAPTURE_FILTER"] = filt
    _log.info(f"CAPTURE_FILTER={cfg.get('CAPTURE_FILTER')}")

    default_p = cfg.get("API_PORT", "8000")
    port = input(c("  API_PORT", BOLD) + f" [{default_p}]: ").strip()
    if port: cfg["API_PORT"] = port
    _log.info(f"API_PORT={cfg.get('API_PORT')}")

    token = input(c("  API_TOKEN", BOLD) + " (blank = no auth): ").strip()
    cfg["API_TOKEN"] = token
    _log.info(f"API_TOKEN set: {bool(token)}")

    _write_env(cfg)
    ok(f".env created → {ENV_FILE}")


# ── Step 4 — tests ────────────────────────────────────────────────────────────
def run_tests() -> None:
    info(f"Running test suite… (full output → {TESTS_LOG.name})")
    _log.info("pytest starting")
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    rc = _run(
        cmd=[str(VENV_PY), "-m", "pytest", "tests/",
             "-v", "--tb=short", "--no-header"],
        log_path=TESTS_LOG, label="pytest", env=env, check=True,
    )
    if rc == 0:
        ok("All tests passed"); _log.info("Tests PASSED")
    else:
        warn(f"Some tests failed — see {TESTS_LOG.name}")
        _log.warning(f"Tests finished with exit code {rc}")
        _tail(TESTS_LOG, n=15)


# ── Step 5 — launch ───────────────────────────────────────────────────────────
def _load_demo_when_ready(url: str, api_token: str = "", timeout: int = 30) -> bool:
    """Wait for the API server, then inject built-in demo traffic once."""
    from urllib.error import HTTPError, URLError
    from urllib.request import Request, urlopen

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        request = Request(f"{url}/api/demo", data=b"", method="POST")
        if api_token:
            request.add_header("X-API-Key", api_token)
        try:
            with urlopen(request, timeout=2) as response:
                result = json.loads(response.read().decode("utf-8"))
            count = int(result.get("frames_injected", 0))
            ok(f"Loaded {count} demo frames.")
            _log.info(f"Startup demo loaded {count} frames")
            return True
        except HTTPError as exc:
            if exc.code in (502, 503, 504):
                time.sleep(0.5)
                continue
            err(f"Startup demo failed: HTTP {exc.code}")
            _log.error(f"Startup demo failed: HTTP {exc.code}")
            return False
        except (URLError, TimeoutError, ConnectionError):
            time.sleep(0.5)
        except (ValueError, OSError) as exc:
            err(f"Startup demo failed: {exc}")
            _log.error(f"Startup demo failed: {exc}")
            return False

    warn("Startup demo timed out; use Load Demo Traffic in the dashboard.")
    _log.warning("Startup demo timed out waiting for API server")
    return False


def launch(args) -> None:
    cfg      = _read_env()
    api_host = cfg.get("API_HOST", "127.0.0.1")
    api_port = cfg.get("API_PORT", "8000")
    url      = f"http://{api_host}:{api_port}"
    env      = {**os.environ, "PYTHONPATH": str(ROOT)}
    procs: list[tuple[str, subprocess.Popen, Path]] = []

    info(f"Starting API server… (output → {SERVER_LOG.name})")
    srv = subprocess.Popen(
        [str(VENV_PY), "-m", "uvicorn", "bridge.api_server:app",
         "--host", api_host, "--port", api_port,
         "--reload", "--reload-exclude", ".venv",
         "--log-level", cfg.get("LOG_LEVEL", "info").lower()],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        cwd=str(ROOT), env=env,
        text=True, encoding="utf-8", errors="replace", bufsize=1,
    )
    procs.append(("API server", srv, SERVER_LOG))
    threading.Thread(target=_stream, args=(srv, SERVER_LOG, "uvicorn"), daemon=True).start()
    ok(f"API server   → {url}")
    ok(f"Swagger docs → {url}/docs")
    _log.info(f"uvicorn pid={srv.pid}")

    # FastAPI lifespan owns the single capture lifecycle and starts/stops
    # the Sniffer instance connected to the API's FrameStore. A second
    # standalone process would capture into a separate store and never feed
    # frames to the dashboard.
    info("Packet capture is managed by the API server lifespan.")

    if args.demo:
        info("Waiting for API readiness before loading demo traffic…")
        threading.Thread(
            target=_load_demo_when_ready,
            args=(url, cfg.get("API_TOKEN", "").strip()),
            daemon=True,
        ).start()

    if not args.no_browser:
        def _open():
            time.sleep(2.5)
            webbrowser.open(url)
            _log.info(f"Browser opened at {url}")
        threading.Thread(target=_open, daemon=True).start()

    print()
    print(c("  ══════════════════════════════════════════════", CYAN))
    print(c(f"  Dashboard    : {url}", BOLD))
    print(c(f"  API Docs     : {url}/docs", DIM))
    print(c(f"  API Stats    : {url}/api/stats", DIM))
    print()
    print(c("  Log files (in logs/):", DIM))
    print(c("    startup.log  — launcher events & errors", DIM))
    print(c("    pip.log      — dependency install output", DIM))
    print(c("    tests.log    — pytest results", DIM))
    print(c("    server.log   — API server / uvicorn", DIM))
    print(c("  ══════════════════════════════════════════════", CYAN))
    print()
    print(c("  Press Ctrl+C to stop all services.", DIM))
    print()

    def shutdown(sig=None, frame=None):
        print()
        info("Shutting down all services…")
        _log.info("Shutdown requested")
        for name, p, _ in procs:
            try: p.terminate(); _log.info(f"Terminated {name} (pid={p.pid})")
            except Exception as e: _log.warning(f"terminate {name}: {e}")
        time.sleep(1.5)
        for name, p, _ in procs:
            try:
                if p.poll() is None:
                    p.kill(); _log.info(f"Killed {name} (pid={p.pid})")
            except Exception: pass
        ok("All services stopped.")
        _log.info("Clean exit")
        sys.exit(0)

    signal.signal(signal.SIGINT,  shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    while True:
        for name, p, log_path in procs:
            code = p.poll()
            if code is not None:
                _log.error(f"{name} exited unexpectedly (code={code})")
                err(f"{name} crashed (exit code {code})")
                err(f"Last output → {log_path}")
                _tail(log_path, n=30)
                shutdown()
        time.sleep(1)


# ── CLI ───────────────────────────────────────────────────────────────────────
def parse_args(argv=None):
    p = argparse.ArgumentParser(
        description="NetVis3D — automated launcher with persistent logging",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "All output is saved to logs/:\n"
            "  startup.log  pip.log  tests.log  server.log  sniffer.log\n\n"
            "Examples:\n"
            "  python start.py\n"
            "  python start.py --skip-tests\n"
            "  python start.py --no-browser\n"
            "  python start.py --force\n"
            "  python start.py --demo\n"
        ),
    )
    p.add_argument("--skip-tests",  action="store_true", help="Skip the test suite")
    p.add_argument("--no-browser",  action="store_true", help="Don't auto-open browser")
    p.add_argument("--force",       action="store_true", help="Skip admin/root prompt")
    p.add_argument("--demo",        action="store_true", help="Load built-in demo traffic after the API is ready")
    return p.parse_args(argv)


# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    args = parse_args()
    banner()
    try:
        # ── Version check FIRST — before creating venv or running pip ──────
        step("0/4", "Python version check")
        check_python_version()

        ensure_admin(args)

        step("1/4", "Virtual environment")
        setup_venv()

        step("2/4", "Dependencies")
        install_deps()

        step("3/4", "Configuration")
        setup_env()

        if not args.skip_tests:
            step("4/4", "Test suite")
            run_tests()
        else:
            info("Tests skipped (--skip-tests)")
            _log.info("Tests skipped via flag")

        step("▶", "Launching NetVis3D")
        launch(args)

    except KeyboardInterrupt:
        print()
        _log.info("Interrupted during setup (Ctrl+C)")
        sys.exit(0)

    except RuntimeError as exc:
        print()
        err(str(exc))
        err("Check the logs/ directory for full details.")
        _log.error(f"Fatal: {exc}")
        sys.exit(1)

    except Exception as exc:
        print()
        err(f"Unexpected error: {exc}")
        _log.error(f"Unexpected: {exc}")
        _log.error(traceback.format_exc())
        err(f"Full traceback → {STARTUP_LOG}")
        sys.exit(1)


if __name__ == "__main__":
    main()