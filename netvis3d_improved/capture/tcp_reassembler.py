# capture/tcp_reassembler.py
# Buffers TCP segments per stream and attempts dissection only when
# a complete application-layer PDU has arrived.
#
# FIX (was bug C1): TCPReassembler is now wired into PacketProcessor.
# FIX (was bug M3): Frame IDs are assigned via a next_id() callable
#   (supplied by FrameStore) rather than the collision-prone
#   meta.id + stream.frame_count formula.

from __future__ import annotations
import time
import hashlib
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Optional, Callable

from capture.dissectors import http_dissector
from capture.models import NetworkFrame, AppProtocol
from capture.pipeline import dissect_frame   # single source of dissection truth


# ── Constants ─────────────────────────────────────────────────────────────────

_MAX_STREAMS        = 4_096    # evict oldest when exceeded
_STREAM_TTL_SECONDS = 120      # evict idle streams after 2 minutes
_MAX_BUF_BYTES      = 1 << 20  # 1 MB per stream — discard runaway buffers
_MAX_TOTAL_BUF_BYTES = 16 << 20  # 16 MB aggregate cap across all active streams


# ── Stream state ──────────────────────────────────────────────────────────────

@dataclass
class _Stream:
    key:         tuple
    buf:         bytearray = field(default_factory=bytearray)
    last_seen:   float     = field(default_factory=time.monotonic)
    fin_seen:    bool      = False
    recent_segments: OrderedDict[tuple, None] = field(default_factory=OrderedDict)
    next_seq: Optional[int] = None
    out_of_order: OrderedDict[int, bytes] = field(default_factory=OrderedDict)
    out_of_order_bytes: int = 0


# ── Reassembler ───────────────────────────────────────────────────────────────

class TCPReassembler:
    """
    Buffers per-stream TCP payloads and dissects complete PDUs.

    Args:
        next_id: Callable that returns a new, globally unique frame ID.
                 Should be FrameStore.next_id in production.

    Usage (called from PacketProcessor.process):
        reassembler = TCPReassembler(next_id=store.next_id)
        results = reassembler.feed(partial_frame, raw_payload, tcp_flags)
        for complete_frame in results:
            store.add(complete_frame)
    """

    def __init__(self, next_id: Callable[[], int]):
        self._next_id  = next_id
        self._streams: OrderedDict[tuple, _Stream] = OrderedDict()

    # ── Public API ─────────────────────────────────────────────────────────

    def feed(
        self,
        frame:     NetworkFrame,
        payload:   bytes,
        tcp_flags: int = 0,
        seq: Optional[int] = None,
    ) -> list[NetworkFrame]:
        """
        Append payload to the stream buffer and extract complete PDUs.
        Returns a (possibly empty) list of fully-dissected NetworkFrames.
        """
        key = (frame.src_ip, frame.src_port, frame.dst_ip, frame.dst_port)

        # RST: discard stream immediately
        if tcp_flags & 0x04:
            self._delete(key)
            return []

        if not payload:
            # A SYN establishes the first expected payload sequence number.
            if (tcp_flags & 0x02) and seq is not None:
                stream = self._get_or_create(key)
                stream.last_seen = time.monotonic()
                stream.next_seq = seq & 0xFFFFFFFF
            return []

        # Reject a single oversized segment instead of appending it after
        # clearing the stream (which previously allowed >1 MiB allocations).
        if len(payload) > _MAX_BUF_BYTES:
            self._delete(key)
            return []

        stream = self._get_or_create(key)
        stream.last_seen = time.monotonic()

        # Suppress exact TCP retransmissions. Sequence number plus a digest
        # distinguishes a retransmission from legitimate repeated payload.
        if seq is not None:
            segment_key = (
                seq & 0xFFFFFFFF,
                len(payload),
                hashlib.blake2s(payload, digest_size=8).digest(),
            )
            if segment_key in stream.recent_segments:
                stream.recent_segments.move_to_end(segment_key)
                return []
            stream.recent_segments[segment_key] = None
            while len(stream.recent_segments) > 256:
                stream.recent_segments.popitem(last=False)

        # Per-stream overflow guard.
        if len(stream.buf) + stream.out_of_order_bytes + len(payload) > _MAX_BUF_BYTES:
            stream.buf.clear()
            stream.out_of_order.clear()
            stream.out_of_order_bytes = 0
            stream.next_seq = None

        # Enforce a global memory budget. Evict least-recently-used streams
        # other than the stream currently receiving data.
        if not self._make_room(key, len(payload)):
            self._delete(key)
            return []

        if seq is None:
            stream.buf += payload
        else:
            contiguous = self._sequence_payload(stream, seq, payload)
            if contiguous:
                stream.buf += contiguous

        if tcp_flags & 0x01:   # FIN received
            stream.fin_seen = True

        results = self._drain(frame, stream)

        if stream.fin_seen and not stream.buf:
            self._delete(key)

        self._evict_stale()
        return results

    def reset(self) -> None:
        self._streams.clear()

    # ── Internal ───────────────────────────────────────────────────────────

    def _get_or_create(self, key: tuple) -> _Stream:
        if key not in self._streams:
            if len(self._streams) >= _MAX_STREAMS:
                self._streams.popitem(last=False)   # evict LRU
            self._streams[key] = _Stream(key=key)
        else:
            self._streams.move_to_end(key)          # mark as recently used
        return self._streams[key]

    def _delete(self, key: tuple) -> None:
        self._streams.pop(key, None)

    def _make_room(self, current_key: tuple, required_bytes: int) -> bool:
        total = sum(len(stream.buf) + stream.out_of_order_bytes for stream in self._streams.values())
        while total + required_bytes > _MAX_TOTAL_BUF_BYTES:
            oldest_key = next(
                (key for key in self._streams if key != current_key), None
            )
            if oldest_key is None:
                return False
            evicted = self._streams.pop(oldest_key)
            total -= len(evicted.buf) + evicted.out_of_order_bytes
        return True

    def _evict_stale(self) -> None:
        now  = time.monotonic()
        dead = [
            k for k, s in self._streams.items()
            if now - s.last_seen > _STREAM_TTL_SECONDS
        ]
        for k in dead:
            del self._streams[k]


    @staticmethod
    def _sequence_payload(stream: _Stream, seq: int, payload: bytes) -> bytes:
        """Return newly contiguous bytes, retaining future segments until gaps close.

        TCP sequence comparisons use 32-bit serial arithmetic. If capture
        starts midstream (without observing SYN), the first payload is used as
        the provisional starting point.
        """
        mask = 0xFFFFFFFF
        seq &= mask
        if stream.next_seq is None:
            stream.next_seq = (seq + len(payload)) & mask
            return payload

        expected = stream.next_seq
        delta = (seq - expected) & mask
        if delta == 0:
            output = bytearray(payload)
            stream.next_seq = (expected + len(payload)) & mask
        elif delta < 0x80000000:
            # Segment begins after a gap. Keep a bounded copy for later.
            if seq not in stream.out_of_order:
                if (len(stream.out_of_order) < 128 and
                        stream.out_of_order_bytes + len(payload) <= _MAX_BUF_BYTES):
                    stream.out_of_order[seq] = payload
                    stream.out_of_order_bytes += len(payload)
            return b""
        else:
            # Segment starts before expected. Trim bytes already delivered.
            overlap = (expected - seq) & mask
            if overlap >= len(payload):
                return b""
            suffix = payload[overlap:]
            output = bytearray(suffix)
            stream.next_seq = (expected + len(suffix)) & mask

        # Consume queued segments that now cover the next expected byte.
        while stream.out_of_order:
            expected = stream.next_seq
            selected = None
            selected_overlap = None
            for pending_seq, pending_data in stream.out_of_order.items():
                forward = (pending_seq - expected) & mask
                if forward == 0:
                    selected = pending_seq
                    selected_overlap = 0
                    break
                if forward >= 0x80000000:
                    overlap = (expected - pending_seq) & mask
                    if overlap < len(pending_data):
                        selected = pending_seq
                        selected_overlap = overlap
                        break
            if selected is None:
                break
            pending_data = stream.out_of_order.pop(selected)
            stream.out_of_order_bytes -= len(pending_data)
            suffix = pending_data[selected_overlap:]
            if not suffix:
                continue
            output.extend(suffix)
            stream.next_seq = (stream.next_seq + len(suffix)) & mask

        return bytes(output)

    def _drain(self, meta: NetworkFrame, stream: _Stream) -> list[NetworkFrame]:
        """
        Extract complete PDUs from stream.buf.
        Incomplete data stays buffered.
        """
        results: list[NetworkFrame] = []

        while stream.buf:
            data   = bytes(stream.buf)
            frame  = self._try_dissect(meta, data)
            if frame is None:
                break   # incomplete PDU — wait for more data

            consumed = self._bytes_consumed(data, frame)
            if consumed <= 0:
                break   # safety: avoid infinite loop

            del stream.buf[:consumed]
            results.append(frame)

        return results

    def _try_dissect(self, meta: NetworkFrame, data: bytes) -> Optional[NetworkFrame]:
        """
        Attempt to parse the head of `data` as one complete PDU.
        Returns a NetworkFrame on success, None if the PDU is incomplete.

        FIX (M3): frame ID is assigned via self._next_id() — globally unique,
        no collision with other streams or concurrent calls.
        """
        # Completeness check before full parse
        if http_dissector.is_http_request(data):
            if not self._http_request_complete(data):
                return None
        elif http_dissector.is_http_response(data):
            pass  # completeness checked after quick parse below

        candidate = NetworkFrame(
            id          = self._next_id(),   # ← unique ID from FrameStore
            ts          = meta.ts,
            src_ip      = meta.src_ip,
            dst_ip      = meta.dst_ip,
            src_port    = meta.src_port,
            dst_port    = meta.dst_port,
            protocol    = meta.protocol,
            ttl         = meta.ttl,
            payload_len = len(data),
            tcp_flags   = meta.tcp_flags,
        )

        result = dissect_frame(candidate, data)  # uses shared pipeline
        if result is None:
            return None

        # For responses, verify completeness after dissection
        if result.http_response is not None:
            if not self._http_response_complete(data, result.http_response):
                return None

        return result

    # ── Completeness heuristics ────────────────────────────────────────────

    @staticmethod
    def _http_request_complete(data: bytes) -> bool:
        sep = b"\r\n\r\n"
        idx = data.find(sep)
        if idx == -1:
            sep = b"\n\n"
            idx = data.find(sep)
        if idx == -1:
            return False

        cl = _extract_content_length(data[:idx])
        if cl is None:
            return True
        return len(data[idx + len(sep):]) >= cl

    @staticmethod
    def _http_response_complete(data: bytes, resp) -> bool:
        sep = b"\r\n\r\n"
        idx = data.find(sep)
        if idx == -1:
            sep = b"\n\n"
            idx = data.find(sep)
        if idx == -1:
            return False

        body_bytes = data[idx + len(sep):]

        # Chunked transfer encoding
        te = (resp.headers or {}).get("transfer-encoding", "")
        if "chunked" in te.lower():
            return _chunked_message_length(data, idx + len(sep)) is not None

        cl = resp.content_length
        if cl is None:
            cl = _extract_content_length(data[:idx])
        if cl is None:
            return True
        return len(body_bytes) >= cl

    @staticmethod
    def _bytes_consumed(data: bytes, frame: NetworkFrame) -> int:
        """Estimate how many bytes from `data` the parsed frame consumed."""
        sep = b"\r\n\r\n"
        idx = data.find(sep)
        if idx == -1:
            sep = b"\n\n"
            idx = data.find(sep)

        if idx == -1:
            return len(data)   # raw JSON — consumed everything

        header_end = idx + len(sep)
        if frame.http_response is not None:
            transfer_encoding = (frame.http_response.headers or {}).get("transfer-encoding", "")
            if "chunked" in transfer_encoding.lower():
                chunked_length = _chunked_message_length(data, header_end)
                return header_end + chunked_length if chunked_length is not None else 0
        cl = _extract_content_length(data[:idx])
        if cl is not None:
            return header_end + cl
        return header_end



def _chunked_message_length(data: bytes, body_start: int) -> Optional[int]:
    """Return encoded chunk-body length, including the terminal chunk/trailers.

    The result is relative to body_start. None means the body is incomplete
    or malformed; no bytes are consumed in that case.
    """
    pos = body_start
    while True:
        line_end = data.find(b"\r\n", pos)
        if line_end < 0:
            return None
        size_token = data[pos:line_end].split(b";", 1)[0].strip()
        try:
            chunk_size = int(size_token, 16)
        except ValueError:
            return None
        pos = line_end + 2

        if chunk_size == 0:
            if data[pos:pos + 2] == b"\r\n":
                return pos + 2 - body_start
            trailer_end = data.find(b"\r\n\r\n", pos)
            if trailer_end < 0:
                return None
            return trailer_end + 4 - body_start

        chunk_end = pos + chunk_size
        if len(data) < chunk_end + 2:
            return None
        if data[chunk_end:chunk_end + 2] != b"\r\n":
            return None
        pos = chunk_end + 2


# ── Helpers ───────────────────────────────────────────────────────────────────

def _extract_content_length(header_bytes: bytes) -> Optional[int]:
    try:
        text = header_bytes.decode("latin-1")
    except Exception:
        return None
    for line in text.splitlines():
        if line.lower().startswith("content-length:"):
            try:
                return int(line.split(":", 1)[1].strip())
            except ValueError:
                return None
    return None
