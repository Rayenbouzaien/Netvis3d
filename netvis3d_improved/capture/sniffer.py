# capture/sniffer.py — Live packet capture using Scapy + Npcap (Windows) / libpcap (Linux/macOS)
# Run as: python -m capture.sniffer
# Requires Npcap on Windows (https://npcap.com) or libpcap on Linux/macOS

from __future__ import annotations
import asyncio
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Optional, Callable, Awaitable

from rich.console import Console
from rich import print as rprint

# Suppress Scapy's noisy startup banner
import logging
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

from scapy.all import (
    get_if_list, conf,
    IP, TCP, Raw,
    AsyncSniffer,
)

from capture.models import NetworkFrame, AppProtocol
from capture.pipeline import dissect_frame
from capture.tcp_reassembler import TCPReassembler
from config import settings

console = Console()


# ── Interface helpers ─────────────────────────────────────────────────────────

def list_interfaces() -> list[str]:
    """Return available network interface names."""
    return get_if_list()


def auto_detect_interface() -> str:
    """
    Pick the most likely 'real' interface.
    Prefers names containing 'Ethernet', 'Wi-Fi', 'eth0', 'en0', etc.
    Falls back to the first available interface.
    """
    ifaces = list_interfaces()
    preferred = ["ethernet", "wi-fi", "wifi", "local area", "eth0", "en0", "ens", "wlan"]
    for iface in ifaces:
        if any(p in iface.lower() for p in preferred):
            return iface
    return ifaces[0] if ifaces else "eth0"


# ── Incremental stats ─────────────────────────────────────────────────────────

@dataclass
class _FrameStats:
    """Aggregate statistics updated atomically as frames arrive."""
    total:      int              = 0
    by_proto:   dict[str, int]   = field(default_factory=dict)
    by_method:  dict[str, int]   = field(default_factory=dict)
    by_status:  dict[str, int]   = field(default_factory=dict)
    rpc_methods: dict[str, int]  = field(default_factory=dict)

    def update(self, frame: NetworkFrame) -> None:
        self.total += 1
        proto = frame.app_protocol.value
        self.by_proto[proto] = self.by_proto.get(proto, 0) + 1

        if frame.http_request:
            m = frame.http_request.method
            self.by_method[m] = self.by_method.get(m, 0) + 1

        if frame.http_response:
            bucket = f"{frame.http_response.status_code // 100}xx"
            self.by_status[bucket] = self.by_status.get(bucket, 0) + 1

        if frame.jsonrpc_request:
            m = frame.jsonrpc_request.method
            self.rpc_methods[m] = self.rpc_methods.get(m, 0) + 1

    def snapshot(self) -> dict:
        return {
            "total":       self.total,
            "by_proto":    dict(self.by_proto),
            "by_method":   dict(self.by_method),
            "by_status":   dict(self.by_status),
            "rpc_methods": dict(self.rpc_methods),
        }


# ── Frame counter / ring buffer ───────────────────────────────────────────────

class FrameStore:
    """
    Thread-safe ring buffer that:
    - Maintains O(1) incremental statistics (no full-scan on /api/stats).
    - Fires async callbacks via call_soon_threadsafe.
    - Provides a globally unique, monotonically increasing frame ID.
    """

    def __init__(self, maxlen: int = 10_000):
        self._buf:       deque[NetworkFrame]                               = deque(maxlen=maxlen)
        self._counter:   int                                               = 0
        self._lock:      threading.Lock                                    = threading.Lock()
        self._callbacks: list[Callable[[NetworkFrame], Awaitable[None]]]  = []
        self._loop:      Optional[asyncio.AbstractEventLoop]               = None
        self._stats:     _FrameStats                                       = _FrameStats()
        self._pending_requests: dict[tuple, deque[NetworkFrame]] = {}
        self._max_pending_per_flow = 64
        self._max_pending_flows = 4096
        self._transaction_ttl_seconds = 120.0

    # ── Event loop integration ────────────────────────────────────────────

    def set_event_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def subscribe(self, cb: Callable[[NetworkFrame], Awaitable[None]]) -> None:
        """Register an async callback invoked for every new frame."""
        self._callbacks.append(cb)

    # ── Write ─────────────────────────────────────────────────────────────

    @staticmethod
    def _flow_key(frame: NetworkFrame) -> tuple:
        return (frame.src_ip, frame.src_port, frame.dst_ip, frame.dst_port, frame.app_protocol)

    def _correlate(self, frame: NetworkFrame) -> None:
        """Pair application requests and responses on a reversed TCP 4-tuple.

        HTTP uses FIFO ordering (including pipelined keep-alive exchanges).
        JSON-RPC additionally matches the response ID, allowing out-of-order
        replies on a multiplexed connection.
        """
        if frame.direction not in ("request", "response"):
            return
        is_request = frame.direction == "request"
        is_rpc = frame.jsonrpc_request is not None or frame.jsonrpc_response is not None
        if is_rpc and is_request and frame.jsonrpc_request.id is None:
            # JSON-RPC notifications have no response by definition.
            frame.transaction_state = "unmatched"
            return

        key = self._flow_key(frame)
        if is_request:
            if key not in self._pending_requests and len(self._pending_requests) >= self._max_pending_flows:
                oldest_key = next(iter(self._pending_requests))
                expired_queue = self._pending_requests.pop(oldest_key)
                for expired in expired_queue:
                    expired.transaction_state = "unmatched"
            queue = self._pending_requests.setdefault(key, deque())
            while queue and (frame.ts - queue[0].ts) > self._transaction_ttl_seconds:
                expired = queue.popleft()
                expired.transaction_state = "unmatched"
            while len(queue) >= self._max_pending_per_flow:
                expired = queue.popleft()
                expired.transaction_state = "unmatched"
            frame.transaction_state = "pending"
            queue.append(frame)
            return

        reverse_key = (frame.dst_ip, frame.dst_port, frame.src_ip, frame.src_port, frame.app_protocol)
        queue = self._pending_requests.get(reverse_key)
        if not queue:
            frame.transaction_state = "unmatched"
            return
        while queue and (frame.ts - queue[0].ts) > self._transaction_ttl_seconds:
            expired = queue.popleft()
            expired.transaction_state = "unmatched"
        if not queue:
            self._pending_requests.pop(reverse_key, None)
            frame.transaction_state = "unmatched"
            return

        match_index = None
        if is_rpc:
            response_id = frame.jsonrpc_response.id if frame.jsonrpc_response else None
            for index, request in enumerate(queue):
                if request.jsonrpc_request and request.jsonrpc_request.id == response_id:
                    match_index = index
                    break
        else:
            match_index = 0

        if match_index is None:
            frame.transaction_state = "unmatched"
            return
        request = queue[match_index]
        del queue[match_index]
        if not queue:
            self._pending_requests.pop(reverse_key, None)
        latency = max(0.0, (frame.ts - request.ts) * 1000.0)
        request.related_frame_id = frame.id
        request.latency_ms = latency
        request.transaction_state = "matched"
        frame.related_frame_id = request.id
        frame.latency_ms = latency
        frame.transaction_state = "matched"

    def add(self, frame: NetworkFrame) -> None:
        """Add a frame, correlate transactions, update stats, and notify clients."""
        with self._lock:
            self._correlate(frame)
            self._buf.append(frame)
            self._counter = max(self._counter, frame.id)
            self._stats.update(frame)   # O(1) — no full-scan needed

        # Fire callbacks from the sniffer thread via the async event loop
        if self._loop and not self._loop.is_closed():
            for cb in self._callbacks:
                self._loop.call_soon_threadsafe(
                    lambda f=frame, c=cb: asyncio.ensure_future(c(f), loop=self._loop)
                )

    def next_id(self) -> int:
        """Return the next globally unique frame ID (thread-safe)."""
        with self._lock:
            self._counter += 1
            return self._counter

    # ── Read ──────────────────────────────────────────────────────────────

    def latest(self, n: int = 100) -> list[NetworkFrame]:
        with self._lock:
            return list(self._buf)[-n:]

    def all(self) -> list[NetworkFrame]:
        with self._lock:
            return list(self._buf)

    def get_stats(self) -> dict:
        """Return a copy of incremental stats — O(1), no buffer scan."""
        with self._lock:
            return self._stats.snapshot()


# ── Packet processor ──────────────────────────────────────────────────────────

class PacketProcessor:
    """
    Converts raw Scapy packets into NetworkFrames via the TCPReassembler.

    FIX (was bug C1): the reassembler is now wired into the live capture
    path. Each TCP segment is fed into the reassembler's buffer; complete
    PDUs are returned and stored.  Previously, http_dissector.dissect()
    was called directly on each raw packet, so any HTTP message split
    across multiple TCP segments was silently dropped.
    """

    def __init__(self, store: FrameStore):
        self.store       = store
        # Pass store.next_id so the reassembler can assign unique IDs
        self.reassembler = TCPReassembler(next_id=store.next_id)

    def process(self, pkt) -> list[NetworkFrame]:
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
            return []

        ip      = pkt[IP]
        tcp     = pkt[TCP]
        raw     = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""
        flags   = int(tcp.flags)

        # Build a skeleton frame — id will be filled by the reassembler
        meta = NetworkFrame(
            id          = 0,          # placeholder; reassembler assigns real ID
            ts          = float(pkt.time),
            src_ip      = str(ip.src),
            dst_ip      = str(ip.dst),
            src_port    = int(tcp.sport),
            dst_port    = int(tcp.dport),
            protocol    = "TCP",
            ttl         = int(ip.ttl),
            payload_len = len(raw),
            tcp_flags   = flags,
        )

        # SYN consumes one sequence number before any payload bytes.
        seq = int(tcp.seq)
        if flags & 0x02:
            seq = (seq + 1) & 0xFFFFFFFF

        frames = self.reassembler.feed(meta, raw, flags, seq=seq)
        for frame in frames:
            self.store.add(frame)
        return frames


# ── Sniffer ───────────────────────────────────────────────────────────────────

class Sniffer:
    """
    Wraps Scapy AsyncSniffer. Runs in a background thread so it doesn't
    block the FastAPI event loop.

    FIX (was bug M4): sniffer packet counters are now protected by a Lock
    to prevent torn reads from the /api/stats endpoint.
    """

    def __init__(self, store: FrameStore):
        self.store      = store
        self.processor  = PacketProcessor(store)
        self._sniffer:  Optional[AsyncSniffer] = None
        self._running = False
        self._state_lock = threading.RLock()
        # Thread-safe counters
        self._stats_lock = threading.Lock()
        self._raw_stats  = {"total": 0, "parsed": 0, "errors": 0}

    def _on_packet(self, pkt) -> None:
        with self._stats_lock:
            self._raw_stats["total"] += 1
        try:
            frames = self.processor.process(pkt)
            with self._stats_lock:
                self._raw_stats["parsed"] += len(frames)
        except Exception as exc:
            with self._stats_lock:
                self._raw_stats["errors"] += 1
            console.print(f"[red]Packet error: {exc}[/red]")

    @property
    def running(self) -> bool:
        with self._state_lock:
            if not self._running or self._sniffer is None:
                return False
            return bool(getattr(self._sniffer, "running", True))

    def start(
        self,
        iface:      Optional[str] = None,
        bpf_filter: str           = "",
        count:      int           = 0,
    ) -> None:
        iface      = iface      or settings.capture_interface or auto_detect_interface()
        bpf_filter = bpf_filter or settings.capture_filter

        console.print(f"[cyan]Starting capture on:[/cyan] [bold]{iface}[/bold]")
        console.print(f"[cyan]BPF filter:[/cyan] {bpf_filter!r}")

        import platform
        if platform.system() == "Windows":
            console.print(
                "[yellow]Note: Run as Administrator on Windows for raw capture.[/yellow]"
            )
        else:
            import os
            if os.geteuid() != 0:
                console.print(
                    "[yellow]Note: Run as root (sudo) on Linux/macOS for raw capture.[/yellow]"
                )

        candidate = AsyncSniffer(
            iface=iface,
            filter=bpf_filter,
            prn=self._on_packet,
            count=count,
            store=False,        # don't buffer in Scapy's own memory
        )
        with self._state_lock:
            # Recheck while holding the lock so concurrent start requests
            # cannot create two Scapy capture workers.
            if self.running:
                return
            self._sniffer = candidate
            try:
                candidate.start()
                self._running = bool(getattr(candidate, "running", True))
                if not self.running:
                    raise RuntimeError("Packet capture stopped during startup.")
            except Exception:
                self._running = False
                self._sniffer = None
                raise

    def stop(self) -> None:
        with self._state_lock:
            active = self._sniffer
            try:
                if active and getattr(active, "running", False):
                    active.stop()
            finally:
                self._running = False
                self._sniffer = None
        console.print("[yellow]Capture stopped.[/yellow]")
        with self._stats_lock:
            s = dict(self._raw_stats)
        console.print(
            f"[green]Packet stats:[/green] "
            f"total={s['total']} parsed={s['parsed']} errors={s['errors']}"
        )

    @property
    def stats(self) -> dict:
        """Thread-safe snapshot of raw packet counters."""
        with self._stats_lock:
            return dict(self._raw_stats)


# ── CLI entrypoint ────────────────────────────────────────────────────────────

def _print_frame(frame: NetworkFrame) -> None:
    tag  = f"[bold cyan]{frame.app_protocol.value.upper()}[/bold cyan]"
    dirn = f"[{'green' if frame.direction == 'request' else 'blue'}]{frame.direction}[/]"
    src  = f"{frame.src_ip}:{frame.src_port}"
    dst  = f"{frame.dst_ip}:{frame.dst_port}"

    extra = ""
    if frame.http_request:
        extra = f" {frame.http_request.method} {frame.http_request.uri}"
    elif frame.http_response:
        extra = f" {frame.http_response.status_code} {frame.http_response.status_text}"
    elif frame.jsonrpc_request:
        extra = f" rpc:{frame.jsonrpc_request.method}(id={frame.jsonrpc_request.id})"
    elif frame.jsonrpc_response:
        err   = "ERROR" if frame.jsonrpc_response.is_error else "OK"
        extra = f" rpc-response:{err}(id={frame.jsonrpc_response.id})"

    rprint(f"  {tag} {dirn} {src} → {dst}{extra}")


if __name__ == "__main__":
    import signal

    store   = FrameStore(maxlen=settings.max_frames_in_memory)
    sniffer = Sniffer(store)

    console.print("[bold cyan]NetVis3D — HTTP/JSON Capture[/bold cyan]")
    console.print()
    console.print("Available interfaces:")
    for i, iface in enumerate(list_interfaces(), 1):
        console.print(f"  {i}. {iface}")
    console.print()

    async def printer(frame: NetworkFrame):
        _print_frame(frame)

    loop = asyncio.new_event_loop()
    store.set_event_loop(loop)
    store.subscribe(printer)

    def run_loop():
        loop.run_forever()

    t = threading.Thread(target=run_loop, daemon=True)
    t.start()

    sniffer.start()

    def handle_sig(sig, frame_):
        sniffer.stop()
        loop.call_soon_threadsafe(loop.stop)

    signal.signal(signal.SIGINT,  handle_sig)
    signal.signal(signal.SIGTERM, handle_sig)

    try:
        while sniffer.running:
            time.sleep(1)
    except KeyboardInterrupt:
        sniffer.stop()
