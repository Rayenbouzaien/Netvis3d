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
