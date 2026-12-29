"""Static smoke tests for the dashboard's interactive topology surface."""

from pathlib import Path


DASHBOARD = (
    Path(__file__).resolve().parents[1]
    / "visualization"
    / "web"
    / "public"
    / "index.html"
)


def test_dashboard_exposes_live_3d_topology_graph():
    html = DASHBOARD.read_text(encoding="utf-8")
    assert 'id="network-graph"' in html
    assert "3d-force-graph@1.82.0" in html
    assert "new window.ForceGraph3D(mount)" in html
    assert "function updateNetworkGraph(frame)" in html
    assert "MAX_GRAPH_NODES=80" in html
    assert "MAX_GRAPH_LINKS=160" in html
    assert "graphNodes.clear()" in html


def test_dashboard_has_webgl_fallback():
    html = DASHBOARD.read_text(encoding="utf-8")
    assert "3D graph unavailable" in html
    assert "3D graph could not initialize" in html



def test_dashboard_supports_error_filter_pause_and_safe_curl_export():
    html = DASHBOARD.read_text(encoding="utf-8")
    assert 'data-filter="errors" data-val="only"' in html
    assert 'id="btn-pause"' in html
    assert "MAX_PAUSED_FRAMES=1000" in html
    assert "function buildCurlCommand(frame)" in html
    assert "function redactJson(value)" in html
    assert "function redactUrlSecrets(value)" in html
    assert "Authorization, cookies, API keys and non-JSON bodies are omitted" in html



def test_dashboard_keeps_filtered_frames_for_later_filter_changes():
    html = DASHBOARD.read_text(encoding="utf-8")
    add_frame = html.split("function addFrame(f){", 1)[1].split("function rowPassesFilter", 1)[0]
    render_frame = html.split("function prependRow(f){", 1)[1].split("function rebuildTable", 1)[0]
    assert "allRows.unshift(f.id)" in add_frame
    assert "if(rowPassesFilter(f))prependRow(f)" in add_frame
    assert "allRows.unshift" not in render_frame


def test_dashboard_rebuilds_empty_state_after_filter_changes():
    html = DASHBOARD.read_text(encoding="utf-8")
    rebuild = html.split("function rebuildTable(){", 1)[1].split("function updateHeaderStats", 1)[0]
    assert "const visibleRows=allRows.filter" in rebuild
    assert "No frames match current filters" in rebuild



def test_dashboard_exposes_live_capture_and_demo_controls():
    html = DASHBOARD.read_text(encoding="utf-8")
    assert 'id="capture-interface"' in html
    assert 'id="btn-start"' in html
    assert 'id="btn-stop"' in html
    assert 'id="btn-demo"' in html
    assert "function startLiveCapture()" in html
    assert "function stopLiveCapture()" in html
    assert "function loadDemoTraffic()" in html
    assert "HTTPS application data remains encrypted" in html


def test_capture_controls_wait_for_authenticated_dashboard_state():
    html = DASHBOARD.read_text(encoding="utf-8")
    assert 'id="capture-interface" aria-label="Capture interface" disabled' in html
    assert "s.capture_running" in html
    assert "populateCaptureInterfaces(s.interfaces||[])" in html



def test_dashboard_renews_sessions_before_websocket_expiry():
    html = DASHBOARD.read_text(encoding="utf-8")
    assert "function renewBrowserSession()" in html
    assert "function scheduleSessionRenewal(authEnabled,expiresIn)" in html
    assert "Math.min(remaining*0.7" in html
    assert "s.session_expires_in" in html
    assert "'/api/session/renew'" in html
    assert "ws.close(4000,'Session renewed')" in html
    assert "if(frameCache[f.id])return" in html



def test_dashboard_uses_one_shared_frame_row_renderer():
    html = DASHBOARD.read_text(encoding="utf-8")
    assert html.count("function createFrameRow(f)") == 1
    prepend = html.split("function prependRow(f){", 1)[1].split("function rebuildTable", 1)[0]
    rebuild = html.split("function rebuildTable(){", 1)[1].split("function updateHeaderStats", 1)[0]
    assert "createFrameRow(f)" in prepend
    assert "createFrameRow(frameCache[id])" in rebuild
    assert "tr.innerHTML" not in prepend
    assert "tr.innerHTML" not in rebuild
