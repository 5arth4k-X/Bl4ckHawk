"""IPinfo integration — geolocation and ASN enrichment for IP indicators."""
from app.config import settings
from app.services.http_client import get_json, ProviderError


async def lookup(ioc_type: str, ioc_value: str) -> dict | None:
    if ioc_type not in ("ipv4", "ipv6"):
        return None

    params = {}
    if settings.IPINFO_API_KEY:
        params["token"] = settings.IPINFO_API_KEY

    try:
        data = await get_json(f"https://ipinfo.io/{ioc_value}/json", params=params)
    except ProviderError as e:
        if e.status_code in (401, 403):
            return {"source": "ipinfo", "error": True, "message": "IPinfo rejected the configured token. Check IPINFO_API_KEY."}
        return {"source": "ipinfo", "error": True, "message": str(e)}

    return {
        "source": "ipinfo",
        "found": True,
        "country": data.get("country"),
        "region": data.get("region"),
        "city": data.get("city"),
        "org": data.get("org"),      # usually contains ASN, e.g. "AS15169 Google LLC"
        "loc": data.get("loc"),      # "lat,long"
        "hostname": data.get("hostname"),
        "raw": data,
    }
