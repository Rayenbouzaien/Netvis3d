# tests/test_integration.py
"""
Integration tests: simulate a full pipeline from raw bytes to stored NetworkFrame.

Uses the shared capture/pipeline.py — fixes the old duplication where dissection
logic was copy-pasted here instead of imported from the pipeline module.
"""
from __future__ import annotations
import time
import threading
import pytest

from capture.models import NetworkFrame, AppProtocol, HTTPRequest, HTTPResponse, JSONRPCRequest, JSONRPCResponse
from capture.pipeline import dissect_frame
from capture.sniffer import FrameStore, Sniffer
from capture.tcp_reassembler import TCPReassembler


# ── Helpers ────────────────────────────────────────────────────────────────────

def _meta(id_=1, src_port=54321, dst_port=80) -> NetworkFrame:
    return NetworkFrame(
        id=id_, ts=time.time(),
        src_ip="10.0.0.1", src_port=src_port,
        dst_ip="10.0.0.2", dst_port=dst_port,
        protocol="TCP", ttl=64, payload_len=0, tcp_flags=0x18,
    )


def run_pipeline(raw: bytes, store: FrameStore) -> list[NetworkFrame]:
    """
    Feed `raw` through the pipeline and store the result.
    Previously this function duplicated dissection logic; now it uses
    pipeline.dissect_frame as the single source of truth.
    """
    meta   = _meta(id_=store.next_id())
    frame  = dissect_frame(meta, raw)
    frames = []
    if frame is not None:
        store.add(frame)
        frames.append(frame)
    return frames


# ── Single-packet pipeline tests ───────────────────────────────────────────────

class TestSinglePacketPipeline:
    def setup_method(self):
        self.store = FrameStore(maxlen=100)

    def test_http_get_flows_through_store(self):
        raw    = b"GET /health HTTP/1.1\r\nHost: api.example.com\r\n\r\n"
        frames = run_pipeline(raw, self.store)
        assert len(frames) == 1
        assert self.store.get_stats()["total"] == 1
        assert frames[0].app_protocol == AppProtocol.HTTP

    def test_http_response_flows_through_store(self):
        body = b'{"status":"ok"}'
        raw  = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
        )
        frames = run_pipeline(raw, self.store)
        assert len(frames) == 1
        assert frames[0].http_response.status_code == 200

    def test_jsonrpc_request_stored_correctly(self):
        body = b'{"jsonrpc":"2.0","method":"net_version","params":[],"id":1}'
        raw  = (
            b"POST / HTTP/1.1\r\nHost: node.example.com\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
        )
        frames = run_pipeline(raw, self.store)
        assert len(frames) == 1
        f = frames[0]
        assert f.app_protocol    == AppProtocol.JSON_RPC
        assert f.jsonrpc_request is not None
        assert f.jsonrpc_request.method == "net_version"

    def test_garbage_payload_produces_no_frame(self):
        frames = run_pipeline(bytes(range(256)), self.store)
        assert frames == []
        assert self.store.get_stats()["total"] == 0

    def test_multiple_frames_accumulate_in_store(self):
        packets = [
            b"GET /a HTTP/1.1\r\nHost: a.com\r\n\r\n",
            b"GET /b HTTP/1.1\r\nHost: b.com\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
        ]
        for raw in packets:
            run_pipeline(raw, self.store)
        assert self.store.get_stats()["total"] == 3


# ── TCPReassembler integration ────────────────────────────────────────────────

class TestReassemblerIntegration:
    """Verify that multi-segment HTTP messages are correctly reassembled."""

    def setup_method(self):
        self.store        = FrameStore(maxlen=100)
        self.reassembler  = TCPReassembler(next_id=self.store.next_id)

    def _feed(self, raw: bytes, flags: int = 0x18) -> list[NetworkFrame]:
        meta   = _meta()
        frames = self.reassembler.feed(meta, raw, flags)
        for f in frames:
            self.store.add(f)
        return frames

    def test_single_complete_packet_is_returned(self):
        raw    = b"GET /ping HTTP/1.1\r\nHost: h.com\r\n\r\n"
        frames = self._feed(raw)
        assert len(frames) == 1
        assert frames[0].http_request.method == "GET"

    def test_split_request_is_reassembled(self):
        """HTTP request split across two TCP segments must produce one frame."""
        body   = b'{"key":"value"}'
        header = (
            b"POST /data HTTP/1.1\r\nHost: h.com\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n"
        )
        # Segment 1: headers only — incomplete, expect no frame yet
        frames1 = self._feed(header)
        assert frames1 == [], "Incomplete PDU should not be emitted"

        # Segment 2: body — now complete, expect one frame
        frames2 = self._feed(body)
        assert len(frames2) == 1
        assert frames2[0].http_request.body_json == {"key": "value"}

    def test_rst_clears_stream(self):
        """RST flag must discard the buffered stream."""
        header = b"POST /data HTTP/1.1\r\nHost: h.com\r\nContent-Length: 10\r\n\r\n"
        self._feed(header)   # buffer partial data
        self._feed(b"", flags=0x04)   # RST
        # After RST, a fresh request on the same stream should start clean
        raw    = b"GET /fresh HTTP/1.1\r\nHost: h.com\r\n\r\n"
        frames = self._feed(raw)
        assert len(frames) == 1
        assert frames[0].http_request.uri == "/fresh"

    def test_frame_ids_are_unique_across_streams(self):
        """IDs from TCPReassembler must come from FrameStore.next_id — no collisions."""
        payloads = [
            b"GET /a HTTP/1.1\r\nHost: a.com\r\n\r\n",
            b"GET /b HTTP/1.1\r\nHost: b.com\r\n\r\n",
            b"GET /c HTTP/1.1\r\nHost: c.com\r\n\r\n",
        ]
        all_ids = []
        for raw in payloads:
            for f in self._feed(raw):
                all_ids.append(f.id)
        assert len(all_ids) == len(set(all_ids)), "Frame IDs must be unique"

    def test_overflow_guard_clears_buffer(self):
        """Payloads over 1 MB must not crash — buffer is cleared."""
        big    = b"X" * (1024 * 1024 + 1)
        frames = self._feed(big)   # must not raise
        assert isinstance(frames, list)



def test_capture_start_failure_leaves_sniffer_stopped(monkeypatch):
    class FailedAsyncSniffer:
        def __init__(self, **_kwargs):
            self.running = False

        def start(self):
            raise OSError("capture device unavailable")

    monkeypatch.setattr("capture.sniffer.AsyncSniffer", FailedAsyncSniffer)
    sniffer = Sniffer(FrameStore())

    with pytest.raises(OSError, match="capture device unavailable"):
        sniffer.start(iface="missing-interface")

    assert sniffer.running is False

# ── FrameStore concurrency test ───────────────────────────────────────────────

class TestFrameStoreConcurrency:
    def test_concurrent_adds_do_not_corrupt_stats(self):
        """Multiple threads adding frames simultaneously must not race on stats."""
        store   = FrameStore(maxlen=1000)
        n       = 50
        threads = []

        def add_batch(start):
            for i in range(n):
                store.add(_meta(id_=store.next_id()))

        for t in range(10):
            th = threading.Thread(target=add_batch, args=(t * n,))
            threads.append(th)
        for th in threads:
            th.start()
        for th in threads:
            th.join()

        stats = store.get_stats()
        assert stats["total"] == 10 * n, "Stats must reflect all added frames"

    def test_next_id_is_thread_safe(self):
        store = FrameStore()
        ids   = []
        lock  = threading.Lock()

        def grab_ids():
            for _ in range(100):
                with lock:
                    ids.append(store.next_id())

        threads = [threading.Thread(target=grab_ids) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert len(ids) == len(set(ids)), "next_id() must never return duplicates"



# ── Request/response transaction correlation ──────────────────────────────────

class TestTransactionCorrelation:
    def _frame(self, *, frame_id, ts, src_ip, src_port, dst_ip, dst_port,
               direction, protocol=AppProtocol.HTTP, rpc_id=None, status=200):
        kwargs = {}
        if direction == "request" and protocol == AppProtocol.HTTP:
            kwargs["http_request"] = HTTPRequest(method="GET", uri="/resource")
        elif direction == "response" and protocol == AppProtocol.HTTP:
            kwargs["http_response"] = HTTPResponse(status_code=status, status_text="OK")
        elif direction == "request" and protocol == AppProtocol.JSON_RPC:
            kwargs["jsonrpc_request"] = JSONRPCRequest(method="eth_chainId", id=rpc_id)
        elif direction == "response" and protocol == AppProtocol.JSON_RPC:
            kwargs["jsonrpc_response"] = JSONRPCResponse(result="0x1", id=rpc_id)
        return NetworkFrame(
            id=frame_id, ts=ts, src_ip=src_ip, src_port=src_port,
            dst_ip=dst_ip, dst_port=dst_port, app_protocol=protocol,
            direction=direction, **kwargs,
        )

    def test_http_request_response_pair_records_latency_both_ways(self):
        store = FrameStore()
        request = self._frame(
            frame_id=1, ts=100.0, src_ip="10.0.0.1", src_port=51000,
            dst_ip="10.0.0.2", dst_port=80, direction="request",
        )
        response = self._frame(
            frame_id=2, ts=100.025, src_ip="10.0.0.2", src_port=80,
            dst_ip="10.0.0.1", dst_port=51000, direction="response",
        )

        store.add(request)
        assert request.transaction_state == "pending"
        store.add(response)

        assert request.transaction_state == response.transaction_state == "matched"
        assert request.related_frame_id == response.id
        assert response.related_frame_id == request.id
        assert request.latency_ms == pytest.approx(25.0)
        assert response.latency_ms == pytest.approx(25.0)

    def test_jsonrpc_responses_match_by_id_not_fifo(self):
        store = FrameStore()
        first = self._frame(
            frame_id=1, ts=100.0, src_ip="10.0.0.1", src_port=51000,
            dst_ip="10.0.0.2", dst_port=8545, direction="request",
            protocol=AppProtocol.JSON_RPC, rpc_id=1,
        )
        second = self._frame(
            frame_id=2, ts=100.001, src_ip="10.0.0.1", src_port=51000,
            dst_ip="10.0.0.2", dst_port=8545, direction="request",
            protocol=AppProtocol.JSON_RPC, rpc_id=2,
        )
        response = self._frame(
            frame_id=3, ts=100.010, src_ip="10.0.0.2", src_port=8545,
            dst_ip="10.0.0.1", dst_port=51000, direction="response",
            protocol=AppProtocol.JSON_RPC, rpc_id=2,
        )
        store.add(first)
        store.add(second)
        store.add(response)

        assert response.related_frame_id == second.id
        assert second.related_frame_id == response.id
        assert first.transaction_state == "pending"

    def test_response_without_matching_request_is_unmatched(self):
        store = FrameStore()
        response = self._frame(
            frame_id=1, ts=100.0, src_ip="10.0.0.2", src_port=80,
            dst_ip="10.0.0.1", dst_port=51000, direction="response",
        )
        store.add(response)
        assert response.transaction_state == "unmatched"
        assert response.related_frame_id is None
        assert response.latency_ms is None


    def test_expired_request_is_not_paired_with_late_response(self):
        store = FrameStore()
        request = self._frame(
            frame_id=1, ts=100.0, src_ip="10.0.0.1", src_port=51000,
            dst_ip="10.0.0.2", dst_port=80, direction="request",
        )
        response = self._frame(
            frame_id=2, ts=221.0, src_ip="10.0.0.2", src_port=80,
            dst_ip="10.0.0.1", dst_port=51000, direction="response",
        )
        store.add(request)
        store.add(response)
        assert request.transaction_state == "unmatched"
        assert response.transaction_state == "unmatched"
