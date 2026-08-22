"""Reverse DNS (PTR record) lookup for IP indicators — no API key needed,
this is a plain DNS query. Part of Module 2's enrichment pipeline per the
original spec (VirusTotal -> AbuseIPDB -> OTX -> Shodan -> IPinfo ->
Reverse DNS -> WHOIS -> ASN Lookup -> Combined Result)."""
import asyncio

import dns.resolver
import dns.reversename
import dns.exception

TIMEOUT_SECONDS = 5.0


def _resolve_ptr_sync(ip_value: str) -> list[str]:
    rev_name = dns.reversename.from_address(ip_value)
    resolver = dns.resolver.Resolver()
    resolver.timeout = TIMEOUT_SECONDS
    resolver.lifetime = TIMEOUT_SECONDS
    answer = resolver.resolve(rev_name, "PTR")
    return [str(rdata).rstrip(".") for rdata in answer]


async def lookup(ioc_type: str, ioc_value: str) -> dict | None:
    if ioc_type not in ("ipv4", "ipv6"):
        return None

    try:
        hostnames = await asyncio.wait_for(
            asyncio.to_thread(_resolve_ptr_sync, ioc_value), timeout=TIMEOUT_SECONDS + 1
        )
    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
        asyncio.TimeoutError,
        OSError,
    ):
        return {"source": "reverse_dns", "hostnames": [], "resolved": False}

    return {"source": "reverse_dns", "hostnames": hostnames, "resolved": True}
