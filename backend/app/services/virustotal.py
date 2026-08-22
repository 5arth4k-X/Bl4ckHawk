"""VirusTotal v3 API integration — file/URL/domain/IP reputation."""
from app.config import settings
from app.services.http_client import get_json, ProviderError

BASE_URL = "https://www.virustotal.com/api/v3"

ENDPOINT_BY_TYPE = {
    "ipv4": "ip_addresses",
    "ipv6": "ip_addresses",
    "domain": "domains",
    "md5": "files",
    "sha1": "files",
    "sha256": "files",
}


async def lookup(ioc_type: str, ioc_value: str) -> dict | None:
    """Returns a normalized VirusTotal result, or None if no API key is
    configured / the lookup fails (graceful degradation)."""
    if not settings.VIRUSTOTAL_API_KEY:
        return None

    if ioc_type == "url":
        import base64
        url_id = base64.urlsafe_b64encode(ioc_value.encode()).decode().strip("=")
        path = f"urls/{url_id}"
    else:
        endpoint = ENDPOINT_BY_TYPE.get(ioc_type)
        if not endpoint:
            return None
        path = f"{endpoint}/{ioc_value}"

    try:
        data = await get_json(
            f"{BASE_URL}/{path}",
            headers={"x-apikey": settings.VIRUSTOTAL_API_KEY},
        )
    except ProviderError as e:
        if e.status_code == 404:
            return {"source": "virustotal", "found": False, "malicious_votes": 0, "suspicious_votes": 0, "total_engines": 0, "detection_ratio_pct": 0}
        if e.status_code in (401, 403):
            return {"source": "virustotal", "error": True, "message": "VirusTotal rejected the configured API key. Check VIRUSTOTAL_API_KEY."}
        return {"source": "virustotal", "error": True, "message": str(e)}

    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    total = sum(stats.values()) or 1
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)

    return {
        "source": "virustotal",
        "found": True,
        "malicious_votes": malicious,
        "suspicious_votes": suspicious,
        "total_engines": total,
        "detection_ratio_pct": round((malicious + suspicious) / total * 100, 1),
        "reputation": attrs.get("reputation"),
        "categories": attrs.get("categories"),
        "raw": attrs,
    }
