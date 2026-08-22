"""
Module 6 — Threat Scoring Engine.

Converts heterogeneous per-source signals into a single 0-100 threat score
with a documented, repeatable methodology (rather than an analyst's gut
feeling), plus a severity band.

Weighting (tunable):
    VirusTotal detection ratio   -> 40%
    AbuseIPDB confidence score   -> 30%
    MalwareBazaar match          -> 20% (binary: found/not found)
    Known-C2 / OTX pulse signal  -> up to +10% boost, capped at 100
"""

WEIGHTS = {
    "virustotal": 0.40,
    "abuseipdb": 0.30,
    "malwarebazaar": 0.20,
}
OTX_BOOST_MAX = 10


def _severity_from_score(score: float) -> str:
    if score <= 20:
        return "low"
    if score <= 40:
        return "medium"
    if score <= 70:
        return "high"
    return "critical"


def calculate_threat_score(sources: dict) -> dict:
    """`sources` is a dict keyed by source name -> that source's normalized
    result dict (as returned by the services/*.py lookup() functions, may
    be missing/None for sources that weren't available, or an
    {"error": True, ...} dict for a source that failed rather than
    returning genuine data — errored sources are excluded from scoring
    the same as an unconfigured one, not treated as a zero/negative
    result."""
    weighted_total = 0.0
    weight_used = 0.0

    def usable(result):
        return bool(result) and not result.get("error")

    vt = sources.get("virustotal")
    if usable(vt) and "detection_ratio_pct" in vt:
        weighted_total += vt["detection_ratio_pct"] * WEIGHTS["virustotal"]
        weight_used += WEIGHTS["virustotal"]

    abuse = sources.get("abuseipdb")
    if usable(abuse) and "abuse_confidence_score" in abuse:
        weighted_total += abuse["abuse_confidence_score"] * WEIGHTS["abuseipdb"]
        weight_used += WEIGHTS["abuseipdb"]

    mb = sources.get("malwarebazaar")
    if usable(mb):
        mb_pct = 100.0 if mb.get("found") else 0.0
        weighted_total += mb_pct * WEIGHTS["malwarebazaar"]
        weight_used += WEIGHTS["malwarebazaar"]

    # Renormalize against only the sources that actually returned data, so
    # a missing API key doesn't silently deflate the score.
    base_score = (weighted_total / weight_used) if weight_used > 0 else 0.0

    boost = 0.0
    otx = sources.get("alienvault_otx")
    if usable(otx) and otx.get("pulse_count", 0) > 0:
        boost += min(OTX_BOOST_MAX, otx["pulse_count"] * 2)

    shodan = sources.get("shodan")
    if usable(shodan) and shodan.get("vulns"):
        boost += min(OTX_BOOST_MAX, len(shodan["vulns"]) * 3)

    final_score = min(100.0, round(base_score + boost, 1))

    return {
        "threat_score": final_score,
        "severity": _severity_from_score(final_score),
        "sources_used": [k for k, v in sources.items() if usable(v)],
        "methodology": (
            "Weighted blend of VirusTotal detection ratio (40%), AbuseIPDB "
            "confidence score (30%), and MalwareBazaar match (20%), "
            "renormalized to sources actually available, plus a bounded "
            "boost for active OTX pulses / known Shodan vulnerabilities. "
            "Sources that errored (auth failure, rate limit, etc.) are "
            "excluded from scoring, the same as an unconfigured source."
        ),
    }
