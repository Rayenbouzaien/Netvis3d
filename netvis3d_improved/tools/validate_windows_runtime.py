#!/usr/bin/env python3
r"""Windows/Npcap runtime acceptance check for NetVis3D.

Run from an elevated PowerShell after installing project requirements:
    .venv\Scripts\python.exe tools\validate_windows_runtime.py

The check starts one local Uvicorn/API process (the API lifespan owns the
single Sniffer instance), replays synthetic demo frames, verifies dashboard
and REST visibility, then sends CTRL+BREAK and checks graceful shutdown.
It does not generate external traffic or save packet captures.
"""
from __future__ import annotations

import ctypes
import datetime as dt
import json
import os
import platform
import secrets
import signal
import socket
import subprocess
import sys
import time
import winreg
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parents[1]
LOG_DIR = ROOT / "logs"
SERVER_LOG = LOG_DIR / "windows-runtime-validation-server.log"
REPORT = LOG_DIR / "windows-runtime-validation.json"
STARTUP_TIMEOUT = 30
SHUTDOWN_TIMEOUT = 20


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def npcap_service_installed() -> bool:
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\npcap",
        ):
            return True
    except OSError:
        return False


def free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def read_log() -> str:
    try:
        return SERVER_LOG.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def wait_for_server(client: httpx.Client, process: subprocess.Popen[Any]) -> None:
    deadline = time.monotonic() + STARTUP_TIMEOUT
    last_error = "server did not respond"
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(
                f"API process exited during startup (code {process.returncode}). "
                f"See {SERVER_LOG}"
            )
        try:
            response = client.get("/")
            if response.status_code == 200 and "NetVis3D" in response.text:
                return
            last_error = f"dashboard returned HTTP {response.status_code}"
        except httpx.HTTPError as exc:
            last_error = str(exc)
        time.sleep(0.5)
    raise RuntimeError(f"API startup timed out: {last_error}. See {SERVER_LOG}")


def main() -> int:
    report: dict[str, Any] = {
        "started_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "platform": platform.platform(),
        "python": sys.version.split()[0],
        "checks": {},
        "status": "failed",
    }
    process: subprocess.Popen[Any] | None = None
    log_handle = None

    try:
        require(os.name == "nt", "This acceptance script must run on Windows.")
        require(is_admin(), "Open PowerShell with Run as administrator, then rerun.")
        require(npcap_service_installed(), "Npcap service is not installed.")
        report["checks"]["administrator"] = "passed"
        report["checks"]["npcap_service"] = "installed"

        python = Path(sys.executable)
        report["python_executable"] = str(python)

        # Verify Scapy can enumerate the Npcap-backed interfaces before startup.
        env = os.environ.copy()
        env["PYTHONPATH"] = str(ROOT)
        env["API_HOST"] = "127.0.0.1"
        env["API_PORT"] = str(free_local_port())
        env["API_TOKEN"] = secrets.token_urlsafe(40)
        # Rich prints Unicode (for example arrows/checkmarks); force UTF-8 in
        # child processes so Windows legacy cp1252 consoles cannot abort replay.
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"
        port = int(env["API_PORT"])
        base_url = f"http://127.0.0.1:{port}"

        probe = subprocess.run(
            [
                str(python),
                "-c",
                "from scapy.all import get_if_list; "
                "import json; print(json.dumps(get_if_list()))",
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        interfaces = json.loads(probe.stdout.strip().splitlines()[-1])
        require(bool(interfaces), "Scapy returned no network interfaces.")
        report["npcap_interfaces"] = interfaces
        report["checks"]["scapy_interface_enumeration"] = "passed"

        LOG_DIR.mkdir(exist_ok=True)
        log_handle = SERVER_LOG.open("w", encoding="utf-8")
        command = [
            str(python), "-m", "uvicorn", "bridge.api_server:app",
            "--host", "127.0.0.1", "--port", str(port),
            "--log-level", "info",
        ]
        process = subprocess.Popen(
            command,
            cwd=ROOT,
            env=env,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
        )
        report["api_pid"] = process.pid
        report["api_port"] = port

        with httpx.Client(base_url=base_url, timeout=5.0) as client:
            wait_for_server(client, process)
            report["checks"]["dashboard_http"] = "passed"

            session = client.post(
                f"{base_url}/api/session",
                headers={"X-API-Key": env["API_TOKEN"]},
            )
            require(session.status_code == 200, f"Session exchange failed: HTTP {session.status_code}")
            stats_response = client.get(f"{base_url}/api/stats")
            require(stats_response.status_code == 200, f"Stats endpoint failed: HTTP {stats_response.status_code}")
            stats_before = stats_response.json()
            report["checks"]["api_session_and_stats"] = "passed"

            # Ensure the API lifespan actually started its one managed capture.
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                log_text = read_log()
                if "Starting capture on:" in log_text:
                    break
                if "Exception in thread" in log_text:
                    raise RuntimeError("Sniffer startup raised an exception; inspect server log.")
                time.sleep(0.25)
            require("Starting capture on:" in read_log(), "API lifespan did not start the managed sniffer.")
            require(read_log().count("Starting capture on:") == 1, "Expected exactly one managed sniffer startup.")
            report["checks"]["single_managed_sniffer_start"] = "passed"
            report["interfaces_from_api"] = stats_before.get("interfaces", [])

            replay = subprocess.run(
                [str(python), "-m", "tools.replay", "--url", base_url, "--quiet"],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            report["replay_exit_code"] = replay.returncode
            require(replay.returncode == 0, f"Demo replay failed: {replay.stderr[-2000:]}")

            frames_response = client.get(
                f"{base_url}/api/frames",
                params={"limit": 1000},
                headers={"X-API-Key": env["API_TOKEN"]},
            )
            require(frames_response.status_code == 200, f"Frames endpoint failed: HTTP {frames_response.status_code}")
            frames = frames_response.json()
            require(isinstance(frames, list) and len(frames) > 0, "Demo replay produced no REST-visible frames.")
            report["demo_frames_visible"] = len(frames)
            report["checks"]["demo_replay_to_rest"] = "passed"

            # The dashboard shell is served separately from the REST frame store.
            dashboard = client.get(base_url)
            require(dashboard.status_code == 200 and "NetVis3D" in dashboard.text, "Dashboard did not serve successfully.")
            report["checks"]["dashboard_after_replay"] = "passed"

        # Gracefully signal the API process. FastAPI lifespan must stop the sniffer.
        require(process is not None, "API process was not created.")
        process.send_signal(signal.CTRL_BREAK_EVENT)
        try:
            exit_code = process.wait(timeout=SHUTDOWN_TIMEOUT)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
            raise RuntimeError("API did not shut down gracefully after CTRL+BREAK.")

        report["api_exit_code"] = exit_code
        log_text = read_log()
        require("Capture stopped." in log_text, "Shutdown log does not confirm capture stopped.")
        require("Application shutdown complete" in log_text, "Uvicorn did not complete application shutdown.")
        report["checks"]["graceful_api_and_capture_shutdown"] = "passed"
        report["status"] = "passed"
        return_code = 0

    except Exception as exc:
        report["error"] = f"{type(exc).__name__}: {exc}"
        return_code = 1
    finally:
        if process is not None and process.poll() is None:
            try:
                process.send_signal(signal.CTRL_BREAK_EVENT)
                process.wait(timeout=SHUTDOWN_TIMEOUT)
            except Exception:
                process.kill()
                process.wait(timeout=5)
        if log_handle is not None:
            log_handle.close()
        report["finished_at_utc"] = dt.datetime.now(dt.timezone.utc).isoformat()
        LOG_DIR.mkdir(exist_ok=True)
        REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))
        print(f"\nEvidence report: {REPORT}")
        if return_code != 0:
            print(f"API server log: {SERVER_LOG}")
    return return_code


if __name__ == "__main__":
    raise SystemExit(main())
