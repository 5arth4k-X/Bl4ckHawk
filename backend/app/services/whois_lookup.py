"""WHOIS domain registration lookup — no API key needed. Part of Module 2's
enrichment pipeline (see reverse_dns.py for the corresponding IP-side
lookup). `python-whois` is a blocking, socket-based library (talks to port
43 WHOIS servers directly), so it's run in a thread via asyncio.to_thread
rather than blocking the event loop."""
import asyncio

import whois

TIMEOUT_SECONDS = 8.0


def _whois_sync(domain: str) -> dict:
    result = whois.whois(domain)
    return dict(result) if result else {}


def _first(value):
    """python-whois sometimes returns a list (e.g. multiple creation dates
    from different registrar fields) — normalize to a single representative
    value for display."""
    if isinstance(value, list):
        return value[0] if value else None
    return value


async def lookup(ioc_type: str, ioc_value: str) -> dict | None:
    if ioc_type != "domain":
        return None

    try:
        raw = await asyncio.wait_for(asyncio.to_thread(_whois_sync, ioc_value), timeout=TIMEOUT_SECONDS)
    except Exception:
        # python-whois raises a variety of loosely-typed errors (socket
        # errors, parsing failures, unregistered-domain errors, and
        # asyncio.TimeoutError from the wait_for above) depending on the
        # registry queried — treat all of them as "no WHOIS data
        # available" rather than failing the whole enrichment run.
        return {"source": "whois", "found": False}

    if not raw or not raw.get("domain_name"):
        return {"source": "whois", "found": False}

    def _iso(value):
        value = _first(value)
        return value.isoformat() if hasattr(value, "isoformat") else (str(value) if value else None)

    return {
        "source": "whois",
        "found": True,
        "registrar": _first(raw.get("registrar")),
        "creation_date": _iso(raw.get("creation_date")),
        "expiration_date": _iso(raw.get("expiration_date")),
        "updated_date": _iso(raw.get("updated_date")),
        "name_servers": list(raw.get("name_servers") or []),
        "org": _first(raw.get("org")),
        "country": _first(raw.get("country")),
    }
