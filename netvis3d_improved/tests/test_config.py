import pytest

from config import validate_api_binding


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "localhost"])
def test_loopback_bind_allows_local_development_without_token(host):
    validate_api_binding(host, None)


@pytest.mark.parametrize("host", ["0.0.0.0", "192.0.2.10", "::", "netvis.example.com"])
def test_external_bind_rejects_missing_token(host):
    with pytest.raises(ValueError, match="API_TOKEN"):
        validate_api_binding(host, None)


def test_external_bind_rejects_short_token():
    with pytest.raises(ValueError, match="32 characters"):
        validate_api_binding("0.0.0.0", "too-short")


def test_external_bind_accepts_token_with_at_least_32_characters():
    validate_api_binding("0.0.0.0", "a" * 32)


def test_loopback_bind_does_not_require_token():
    validate_api_binding("127.0.0.1", "")
