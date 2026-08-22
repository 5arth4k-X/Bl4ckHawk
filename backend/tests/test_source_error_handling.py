"""Regression tests for the second audit pass: MalwareBazaar's Auth-Key
requirement, and the error-vs-not-found distinction added to every source
module so a real failure is no longer indistinguishable from a clean
negative result.
"""
import httpx
import pytest

from app.services import malwarebazaar, shodan


@pytest.mark.asyncio
async def test_malwarebazaar_skipped_without_auth_key(monkeypatch):
    monkeypatch.setattr("app.config.settings.MALWAREBAZAAR_API_KEY", "")
    result = await malwarebazaar.lookup("sha256", "a" * 64)
    assert result is None  # not configured, same as any other unset key


@pytest.mark.asyncio
async def test_malwarebazaar_sends_auth_key_header(monkeypatch):
    monkeypatch.setattr("app.config.settings.MALWAREBAZAAR_API_KEY", "test-key")
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["auth_key"] = request.headers.get("Auth-Key")
        return httpx.Response(200, json={"query_status": "no_results"})

    real_async_client = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real_async_client(transport=httpx.MockTransport(handler), **kw))

    result = await malwarebazaar.lookup("sha256", "a" * 64)
    assert seen["auth_key"] == "test-key"
    assert result == {"source": "malwarebazaar", "found": False}


@pytest.mark.asyncio
async def test_malwarebazaar_401_is_a_visible_error_not_none(monkeypatch):
    monkeypatch.setattr("app.config.settings.MALWAREBAZAAR_API_KEY", "bad-key")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text="Unauthorized")

    real_async_client = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real_async_client(transport=httpx.MockTransport(handler), **kw))

    result = await malwarebazaar.lookup("sha256", "a" * 64)
    assert result["error"] is True
    assert "Auth-Key" in result["message"]


@pytest.mark.asyncio
async def test_malwarebazaar_found_returns_signature(monkeypatch):
    monkeypatch.setattr("app.config.settings.MALWAREBAZAAR_API_KEY", "test-key")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={
            "query_status": "ok",
            "data": [{"file_type": "exe", "signature": "AgentTesla", "first_seen": "2026-01-01", "tags": ["exe"]}],
        })

    real_async_client = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real_async_client(transport=httpx.MockTransport(handler), **kw))

    result = await malwarebazaar.lookup("sha256", "a" * 64)
    assert result["found"] is True
    assert result["signature"] == "AgentTesla"


@pytest.mark.asyncio
async def test_shodan_404_is_a_clean_not_found(monkeypatch):
    """The most common real-world Shodan response for an unindexed IP
    (e.g. most IoT/residential IPs) — this must NOT be reported as an
    error."""
    monkeypatch.setattr("app.config.settings.SHODAN_API_KEY", "test-key")

    async def fake_get_json(url, **kwargs):
        from app.services.http_client import ProviderError
        raise ProviderError("not found", status_code=404)

    monkeypatch.setattr("app.services.shodan.get_json", fake_get_json)

    result = await shodan.lookup("ipv4", "203.0.113.5")
    assert result == {"source": "shodan", "found": False, "open_ports": [], "vulns": []}
    assert "error" not in result


@pytest.mark.asyncio
async def test_shodan_auth_failure_is_a_visible_error(monkeypatch):
    monkeypatch.setattr("app.config.settings.SHODAN_API_KEY", "bad-key")

    async def fake_get_json(url, **kwargs):
        from app.services.http_client import ProviderError
        raise ProviderError("unauthorized", status_code=401)

    monkeypatch.setattr("app.services.shodan.get_json", fake_get_json)

    result = await shodan.lookup("ipv4", "203.0.113.5")
    assert result["error"] is True
    assert "SHODAN_API_KEY" in result["message"]


@pytest.mark.asyncio
async def test_shodan_skipped_without_key(monkeypatch):
    monkeypatch.setattr("app.config.settings.SHODAN_API_KEY", "")
    result = await shodan.lookup("ipv4", "203.0.113.5")
    assert result is None
