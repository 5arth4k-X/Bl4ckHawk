"""AlienVault OTX integration — community-sourced threat pulses."""
from app.config import settings
from app.services.http_client import get_json, ProviderError

BASE_URL = "https://otx.alienvault.com/api/v1/indicators"

SECTION_BY_TYPE = {
    "ipv4": "IPv4",
    "ipv6": "IPv6",
    "domain": "domain",
    "url": "url",
    "md5": "file",
    "sha1": "file",
    "sha256": "file",
}


async def lookup(ioc_type: str, ioc_value: str) -> dict | None:
    section = SECTION_BY_TYPE.get(ioc_type)
    if not section or not settings.ALIENVAULT_OTX_API_KEY:
        return None

    try:
        data = await get_json(
            f"{BASE_URL}/{section}/{ioc_value}/general",
            headers={"X-OTX-API-KEY": settings.ALIENVAULT_OTX_API_KEY},
        )
    except ProviderError as e:
        if e.status_code in (401, 403):
            return {"source": "alienvault_otx", "error": True, "message": "AlienVault OTX rejected the configured API key. Check ALIENVAULT_OTX_API_KEY."}
        if e.status_code == 404:
            return {"source": "alienvault_otx", "found": False, "pulse_count": 0, "pulse_names": [], "tags": [], "malware_families": []}
        return {"source": "alienvault_otx", "error": True, "message": str(e)}

    pulse_info = data.get("pulse_info", {})
    return {
        "source": "alienvault_otx",
        "found": True,
        "pulse_count": pulse_info.get("count", 0),
        "pulse_names": [p.get("name") for p in pulse_info.get("pulses", [])[:5]],
        "tags": pulse_info.get("tags", []),
        "malware_families": pulse_info.get("related", {}).get("alienvault", {}).get("malware_families", []),
        "raw": data,
    }
