# tests/test_tcp_reassembler.py
import time
import pytest
from capture.tcp_reassembler import TCPReassembler, _extract_content_length
from capture.models import NetworkFrame, AppProtocol


class _IDCounter:
    """Simple counter for generating unique frame IDs."""
    def __init__(self):
        self.count = 0
    
    def __call__(self):
        self.count += 1
        return self.count


@pytest.fixture
def id_gen():
    """Provides a callable that generates unique frame IDs."""
    return _IDCounter()


def _make_meta(src_ip="1.1.1.1", src_port=50000,
               dst_ip="2.2.2.2", dst_port=80) -> NetworkFrame:
    return NetworkFrame(
        id=1, ts=time.time(),
        src_ip=src_ip, src_port=src_port,
        dst_ip=dst_ip,  dst_port=dst_port,
        protocol="TCP", ttl=64, payload_len=0,
    )


# ── Single-packet cases ───────────────────────────────────────────────────────

def test_complete_get_in_one_packet(id_gen):
    r = TCPReassembler(next_id=id_gen)
    meta = _make_meta()
    raw  = b"GET /api HTTP/1.1\r\nHost: x.com\r\n\r\n"
    frames = r.feed(meta, raw)
    assert len(frames) == 1
    assert frames[0].http_request.method == "GET"
    assert frames[0].app_protocol == AppProtocol.HTTP


def test_complete_post_json_in_one_packet(id_gen):
    r    = TCPReassembler(next_id=id_gen)
    meta = _make_meta()
    body = b'{"name":"Alice"}'
    raw  = (
        b"POST /users HTTP/1.1\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: " + str(len(body)).encode() + b"\r\n"
        b"\r\n" + body
    )
    frames = r.feed(meta, raw)
    assert len(frames) == 1
    assert frames[0].http_request.body_json == {"name": "Alice"}


def test_complete_response_in_one_packet(id_gen):
    r    = TCPReassembler(next_id=id_gen)
    meta = _make_meta(src_ip="2.2.2.2", src_port=80,
                       dst_ip="1.1.1.1", dst_port=50000)
    body = b'{"status":"ok"}'
    raw  = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: " + str(len(body)).encode() + b"\r\n"
        b"\r\n" + body
    )
    frames = r.feed(meta, raw)
    assert len(frames) == 1
    assert frames[0].http_response.status_code == 200
    assert frames[0].http_response.body_json == {"status": "ok"}


# ── Fragmented / multi-packet cases ──────────────────────────────────────────

def test_fragmented_header(id_gen):
    """Header split across two packets — no frame until second arrives."""
    r    = TCPReassembler(next_id=id_gen)
    meta = _make_meta()
    # First half of headers
    frames1 = r.feed(meta, b"GET /api HTTP/1.1\r\nHost: ")
    assert frames1 == []
    # Second half completes the headers
    frames2 = r.feed(meta, b"x.com\r\n\r\n")
    assert len(frames2) == 1
    assert frames2[0].http_request.method == "GET"


def test_fragmented_body(id_gen):
    """Body arrives in two separate packets."""
    r    = TCPReassembler(next_id=id_gen)
    meta = _make_meta()
    body = b'{"action":"login","user":"bob"}'
    header = (
        b"POST /auth HTTP/1.1\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: " + str(len(body)).encode() + b"\r\n"
        b"\r\n"
    )
    # Headers only — no frame yet
    frames1 = r.feed(meta, header + body[:10])
    assert frames1 == []
    # Rest of body
    frames2 = r.feed(meta, body[10:])
    assert len(frames2) == 1
    assert frames2[0].http_request.body_json["action"] == "login"


def test_two_pipelined_requests(id_gen):
    """HTTP pipelining: two requests in one TCP segment."""
    r    = TCPReassembler(next_id=id_gen)
    meta = _make_meta()
    r1   = b"GET /one HTTP/1.1\r\nHost: x.com\r\n\r\n"
    r2   = b"GET /two HTTP/1.1\r\nHost: x.com\r\n\r\n"
    frames = r.feed(meta, r1 + r2)
    assert len(frames) == 2
    assert frames[0].http_request.uri == "/one"
    assert frames[1].http_request.uri == "/two"


# ── RST / FIN handling ────────────────────────────────────────────────────────

def test_rst_clears_stream(id_gen):
    r    = TCPReassembler(next_id=id_gen)
    meta = _make_meta()
    r.feed(meta, b"GET /partial")       # incomplete
    assert len(r._streams) == 1
    r.feed(meta, b"", tcp_flags=0x04)   # RST flag
    assert len(r._streams) == 0


def test_fin_flushes_and_closes(id_gen):
    r    = TCPReassembler(next_id=id_gen)
    meta = _make_meta()
    raw  = b"GET /fin HTTP/1.1\r\nHost: x.com\r\n\r\n"
    frames = r.feed(meta, raw, tcp_flags=0x01)   # FIN flag
    assert len(frames) == 1
    # Stream should be gone after FIN + empty buffer
    assert (_make_meta().src_ip, _make_meta().src_port,
            _make_meta().dst_ip, _make_meta().dst_port) not in r._streams


# ── JSON-RPC over HTTP ────────────────────────────────────────────────────────

def test_jsonrpc_in_post(id_gen):
    r    = TCPReassembler(next_id=id_gen)
    meta = _make_meta()
    body = b'{"jsonrpc":"2.0","method":"getUser","params":{"id":5},"id":"req-1"}'
    raw  = (
        b"POST /rpc HTTP/1.1\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: " + str(len(body)).encode() + b"\r\n"
        b"\r\n" + body
    )
    frames = r.feed(meta, raw)
    assert len(frames) == 1
    f = frames[0]
    assert f.app_protocol == AppProtocol.JSON_RPC
    assert f.jsonrpc_request.method == "getUser"
    assert f.jsonrpc_request.id == "req-1"



def test_chunked_response_is_consumed_before_next_response(id_gen):
    """Chunk framing, including the terminal chunk, must be removed as one PDU."""
    r = TCPReassembler(next_id=id_gen)
    meta = _make_meta(src_ip="2.2.2.2", src_port=80,
                      dst_ip="1.1.1.1", dst_port=50000)
    chunked = (
        b"HTTP/1.1 200 OK\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"Content-Type: text/plain\r\n\r\n"
        b"4\r\nWiki\r\n"
        b"5\r\npedia\r\n"
        b"0\r\n\r\n"
    )
    following = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"

    frames = r.feed(meta, chunked + following)
    assert [frame.http_response.status_code for frame in frames] == [200, 204]
    assert frames[0].http_response.body == "Wikipedia"
    key = (meta.src_ip, meta.src_port, meta.dst_ip, meta.dst_port)
    assert bytes(r._streams[key].buf) == b""


def test_chunked_response_waits_for_terminal_chunk(id_gen):
    r = TCPReassembler(next_id=id_gen)
    meta = _make_meta(src_ip="2.2.2.2", src_port=80,
                      dst_ip="1.1.1.1", dst_port=50000)
    prefix = (
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        b"3\r\nabc\r\n"
    )
    assert r.feed(meta, prefix) == []
    frames = r.feed(meta, b"0\r\n\r\n")
    assert len(frames) == 1
    assert frames[0].http_response.status_code == 200


def test_exact_retransmission_is_not_appended_twice(id_gen):
    r = TCPReassembler(next_id=id_gen)
    meta = _make_meta()
    body = b'{"ok":true}'
    header = (
        b"POST /submit HTTP/1.1\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n"
    )
    assert r.feed(meta, header, seq=1000) == []
    # Same TCP sequence and payload: this is a retransmission, not new data.
    assert r.feed(meta, header, seq=1000) == []
    frames = r.feed(meta, body, seq=1000 + len(header))
    assert len(frames) == 1
    assert frames[0].http_request.body_json == {"ok": True}


# ── Helper tests ──────────────────────────────────────────────────────────────

def test_extract_content_length():
    headers = b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\nContent-Type: text/plain"
    assert _extract_content_length(headers) == 42


def test_extract_content_length_missing():
    headers = b"HTTP/1.1 204 No Content\r\n"
    assert _extract_content_length(headers) is None


def test_empty_payload_no_frames(id_gen):
    r      = TCPReassembler(next_id=id_gen)
    meta   = _make_meta()
    frames = r.feed(meta, b"")
    assert frames == []


def test_reset_clears_all(id_gen):
    r    = TCPReassembler(next_id=id_gen)
    meta = _make_meta()
    r.feed(meta, b"GET /partial")
    assert len(r._streams) > 0
    r.reset()
    assert len(r._streams) == 0


# ── Resource-bound regression tests ──────────────────────────────────────────

def test_oversized_single_segment_is_rejected(id_gen):
    from capture.tcp_reassembler import _MAX_BUF_BYTES

    r = TCPReassembler(next_id=id_gen)
    frames = r.feed(_make_meta(), b"x" * (_MAX_BUF_BYTES + 1))
    assert frames == []
    assert len(r._streams) == 0


def test_aggregate_buffer_budget_evicts_oldest_stream(id_gen, monkeypatch):
    import capture.tcp_reassembler as reassembler_module

    monkeypatch.setattr(reassembler_module, "_MAX_TOTAL_BUF_BYTES", 10)
    r = TCPReassembler(next_id=id_gen)
    first = _make_meta(src_ip="1.1.1.1")
    second = _make_meta(src_ip="3.3.3.3")

    assert r.feed(first, b"GET /a") == []
    first_key = (first.src_ip, first.src_port, first.dst_ip, first.dst_port)
    assert first_key in r._streams

    assert r.feed(second, b"GET /b") == []
    second_key = (second.src_ip, second.src_port, second.dst_ip, second.dst_port)
    assert first_key not in r._streams
    assert second_key in r._streams
    assert sum(len(stream.buf) for stream in r._streams.values()) <= 10


def test_out_of_order_segments_are_reassembled_after_gap_closes(id_gen):
    r = TCPReassembler(next_id=id_gen)
    meta = _make_meta()
    raw = b"GET /ordered HTTP/1.1\\r\\nHost: x.com\\r\\n\\r\\n"
    base = 5001
    # Observe the SYN first so the receiver knows the expected sequence.
    assert r.feed(meta, b"", tcp_flags=0x02, seq=base) == []
    first, second, third = raw[:10], raw[10:22], raw[22:]

    assert r.feed(meta, third, seq=base + 22) == []
    assert r.feed(meta, first, seq=base) == []
    frames = r.feed(meta, second, seq=base + 10)

    assert len(frames) == 1
    assert frames[0].http_request.uri == "/ordered"


def test_partially_overlapping_segment_only_appends_new_bytes(id_gen):
    r = TCPReassembler(next_id=id_gen)
    meta = _make_meta()
    raw = b"GET /overlap HTTP/1.1\\r\\nHost: x.com\\r\\n\\r\\n"
    base = 9001
    assert r.feed(meta, b"", tcp_flags=0x02, seq=base) == []
    assert r.feed(meta, raw[:18], seq=base) == []
    frames = r.feed(meta, raw[12:], seq=base + 12)

    assert len(frames) == 1
    assert frames[0].http_request.uri == "/overlap"


def test_sequence_number_wraparound(id_gen):
    r = TCPReassembler(next_id=id_gen)
    meta = _make_meta()
    raw = b"GET /wrap HTTP/1.1\\r\\nHost: x.com\\r\\n\\r\\n"
    base = 0xFFFFFFF8
    assert r.feed(meta, b"", tcp_flags=0x02, seq=base) == []
    split = 12
    assert r.feed(meta, raw[split:], seq=(base + split) & 0xFFFFFFFF) == []
    frames = r.feed(meta, raw[:split], seq=base)

    assert len(frames) == 1
    assert frames[0].http_request.uri == "/wrap"
