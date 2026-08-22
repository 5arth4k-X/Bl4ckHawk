"""AbuseIPDB integration — malicious IP reputation and abuse reports."""
from app.config import settings
from app.services.http_client import get_json, ProviderError

BASE_URL = "https://api.abuseipdb.com/api/v2/check"


async def lookup(ioc_type: str, ioc_value: str) -> dict | None:
    if ioc_type not in ("ipv4", "ipv6") or not settings.ABUSEIPDB_API_KEY:
        return None

    try:
        data = await get_json(
            BASE_URL,
            headers={
                "Key": settings.ABUSEIPDB_API_KEY,
                "Accept": "application/json",
            },
            params={"ipAddress": ioc_value, "maxAgeInDays": 90, "verbose": "true"},
        )
    except ProviderError as e:
        if e.status_code in (401, 403):
            return {"source": "abuseipdb", "error": True, "message": "AbuseIPDB rejected the configured API key. Check ABUSEIPDB_API_KEY."}
        return {"source": "abuseipdb", "error": True, "message": str(e)}

    d = data.get("data", {})
    return {
        "source": "abuseipdb",
        "found": True,
        "abuse_confidence_score": d.get("abuseConfidenceScore", 0),
        "total_reports": d.get("totalReports", 0),
        "is_whitelisted": d.get("isWhitelisted"),
        "country_code": d.get("countryCode"),
        "isp": d.get("isp"),
        "usage_type": d.get("usageType"),
        "last_reported_at": d.get("lastReportedAt"),
        "raw": d,
    }
