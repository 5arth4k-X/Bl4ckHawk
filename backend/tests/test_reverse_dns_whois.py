import pytest

from app.services import reverse_dns, whois_lookup


@pytest.mark.asyncio
async def test_reverse_dns_only_applies_to_ip_types():
    assert await reverse_dns.lookup("domain", "example.com") is None
    assert await reverse_dns.lookup("md5", "d41d8cd98f00b204e9800998ecf8427e") is None


@pytest.mark.asyncio
async def test_whois_only_applies_to_domain_type():
    assert await whois_lookup.lookup("ipv4", "8.8.8.8") is None
    assert await whois_lookup.lookup("sha256", "e" * 64) is None


@pytest.mark.asyncio
async def test_reverse_dns_handles_resolution_failure_gracefully(monkeypatch):
    """Simulate an unreachable/timing-out DNS server — should degrade to
    a structured 'not resolved' result, never raise."""
    import dns.exception

    def _raise_timeout(ip_value):
        raise dns.exception.Timeout()

    monkeypatch.setattr(reverse_dns, "_resolve_ptr_sync", _raise_timeout)
    result = await reverse_dns.lookup("ipv4", "1.2.3.4")
    assert result == {"source": "reverse_dns", "hostnames": [], "resolved": False}


@pytest.mark.asyncio
async def test_reverse_dns_success_path(monkeypatch):
    monkeypatch.setattr(reverse_dns, "_resolve_ptr_sync", lambda ip: ["host.example.com"])
    result = await reverse_dns.lookup("ipv4", "1.2.3.4")
    assert result == {"source": "reverse_dns", "hostnames": ["host.example.com"], "resolved": True}


@pytest.mark.asyncio
async def test_whois_handles_lookup_failure_gracefully(monkeypatch):
    """Simulate the WHOIS server being unreachable — should degrade to
    'found: False', never raise."""
    def _raise_error(domain):
        raise TimeoutError("simulated WHOIS timeout")

    monkeypatch.setattr(whois_lookup, "_whois_sync", _raise_error)
    result = await whois_lookup.lookup("domain", "example.com")
    assert result == {"source": "whois", "found": False}


@pytest.mark.asyncio
async def test_whois_success_path(monkeypatch):
    fake_result = {
        "domain_name": "EXAMPLE.COM",
        "registrar": "Example Registrar Inc.",
        "creation_date": None,
        "expiration_date": None,
        "updated_date": None,
        "name_servers": ["ns1.example.com", "ns2.example.com"],
        "org": "Example Org",
        "country": "US",
    }
    monkeypatch.setattr(whois_lookup, "_whois_sync", lambda domain: fake_result)
    result = await whois_lookup.lookup("domain", "example.com")
    assert result["found"] is True
    assert result["registrar"] == "Example Registrar Inc."
    assert result["name_servers"] == ["ns1.example.com", "ns2.example.com"]


@pytest.mark.asyncio
async def test_whois_no_domain_name_treated_as_not_found(monkeypatch):
    monkeypatch.setattr(whois_lookup, "_whois_sync", lambda domain: {})
    result = await whois_lookup.lookup("domain", "example.com")
    assert result == {"source": "whois", "found": False}
