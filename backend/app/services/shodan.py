"""Shodan integration — internet-exposed asset / open-port data for IPs.

Shodan only has data for hosts it has actually scanned/indexed. Most IPs —
especially IoT devices behind NAT, on residential ISPs, or simply never
crawled — return a clean 404 ("No information available for that IP"),
which is the expected, common case and is NOT an error. Anything else
(auth failure, rate limit, 5xx) is a real integration error and is
surfaced as one instead of being flattened into the same "no data" shape.
"""
from app.config import settings
from app.services.http_client import get_json, ProviderError


async def lookup(ioc_type: str, ioc_value: str) -> dict | None:
    if ioc_type not in ("ipv4", "ipv6"):
        return None
    if not settings.SHODAN_API_KEY:
        return None

    try:
        data = await get_json(
            f"https://api.shodan.io/shodan/host/{ioc_value}",
            params={"key": settings.SHODAN_API_KEY},
        )
    except ProviderError as e:
        if e.status_code == 404:
            # Genuinely not indexed by Shodan — a real, clean negative result.
            return {"source": "shodan", "found": False, "open_ports": [], "vulns": []}
        if e.status_code == 401:
            return {
                "source": "shodan",
                "error": True,
                "message": "Shodan rejected the configured API key (401). Check SHODAN_API_KEY.",
            }
        return {"source": "shodan", "error": True, "message": str(e)}

    return {
        "source": "shodan",
        "found": True,
        "open_ports": data.get("ports", []),
        "org": data.get("org"),
        "os": data.get("os"),
        "hostnames": data.get("hostnames", []),
        "vulns": list(data.get("vulns", [])),
        "raw": {k: v for k, v in data.items() if k != "data"},  # trim verbose banner dumps
    }
