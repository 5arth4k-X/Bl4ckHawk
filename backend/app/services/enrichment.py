"""
Module 2 — IOC Enrichment Engine (orchestrator).

Fans out to every relevant source concurrently via asyncio.gather, so a
single IOC lookup takes as long as the *slowest* provider rather than the
sum of all of them. Each individual provider module already degrades
gracefully (returns None) on missing keys or failures, so this layer never
needs try/except around a single source.
"""
import asyncio

from app.services import (
    virustotal, abuseipdb, ipinfo, alienvault_otx, shodan, malwarebazaar,
    reverse_dns, whois_lookup,
)
from app.services.scoring import calculate_threat_score
from app.services.mitre_attack import map_families_to_techniques

SOURCE_MODULES = {
    "virustotal": virustotal.lookup,
    "abuseipdb": abuseipdb.lookup,
    "ipinfo": ipinfo.lookup,
    "alienvault_otx": alienvault_otx.lookup,
    "shodan": shodan.lookup,
    "malwarebazaar": malwarebazaar.lookup,
    "reverse_dns": reverse_dns.lookup,
    "whois": whois_lookup.lookup,
}


async def enrich_ioc(ioc_type: str, ioc_value: str) -> dict:
    names = list(SOURCE_MODULES.keys())
    results = await asyncio.gather(
        *(fn(ioc_type, ioc_value) for fn in SOURCE_MODULES.values()),
        return_exceptions=True,
    )

    sources = {}
    for name, result in zip(names, results):
        if isinstance(result, Exception):
            # An uncaught bug in a provider module (not the normal
            # ProviderError path, which each module already handles) —
            # surface it instead of silently discarding it as "no data",
            # which would be indistinguishable from a clean negative result.
            sources[name] = {"source": name, "error": True, "message": f"{type(result).__name__}: {result}"}
        else:
            sources[name] = result

    scoring = calculate_threat_score(sources)

    malware_families = []
    mb = sources.get("malwarebazaar")
    if mb and mb.get("signature"):
        malware_families.append(mb["signature"])
    otx = sources.get("alienvault_otx")
    if otx:
        malware_families.extend(otx.get("malware_families", []))

    mitre = map_families_to_techniques(malware_families) if malware_families else {
        "techniques": [], "recommendations": [],
    }

    return {
        "ioc_type": ioc_type,
        "ioc_value": ioc_value,
        "sources": sources,
        "malware_families": malware_families,
        "mitre_attack": mitre,
        **scoring,
    }
