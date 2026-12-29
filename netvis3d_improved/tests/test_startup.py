from urllib.error import HTTPError

from start import _load_demo_when_ready, parse_args


class _DemoResponse:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def read(self):
        return b'{"status":"ok","frames_injected":13}'


def test_parse_args_accepts_demo_flag():
    args = parse_args(["--demo", "--skip-tests", "--no-browser"])
    assert args.demo is True
    assert args.skip_tests is True
    assert args.no_browser is True


def test_startup_demo_posts_to_api_with_configured_token(monkeypatch):
    captured = {}

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["method"] = request.get_method()
        captured["token"] = request.get_header("X-api-key")
        captured["timeout"] = timeout
        return _DemoResponse()

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    assert _load_demo_when_ready("http://127.0.0.1:8000", "demo-secret", timeout=1)
    assert captured["url"] == "http://127.0.0.1:8000/api/demo"
    assert captured["method"] == "POST"
    assert captured["token"] == "demo-secret"
    assert captured["timeout"] == 2


def test_startup_demo_stops_on_authentication_failure(monkeypatch):
    def unauthorized(request, timeout):
        raise HTTPError(request.full_url, 401, "Unauthorized", hdrs=None, fp=None)

    monkeypatch.setattr("urllib.request.urlopen", unauthorized)
    assert _load_demo_when_ready("http://127.0.0.1:8000", "wrong-token", timeout=1) is False
