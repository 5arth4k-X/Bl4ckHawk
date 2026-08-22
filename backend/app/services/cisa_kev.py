"""
CISA Known Exploited Vulnerabilities (KEV) catalog integration.
The full catalog is a single JSON file published by CISA — no API key
required. We cache it in-process and refresh periodically via the Celery
beat schedule (see tasks.py) rather than re-fetching on every CVE lookup.
"""
import httpx

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

_cache: dict = {"vulnerabilities": {}, "loaded": False}


async def refresh_kev_cache() -> int:
    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.get(KEV_URL)
        resp.raise_for_status()
        data = resp.json()

    _cache["vulnerabilities"] = {v["cveID"]: v for v in data.get("vulnerabilities", [])}
    _cache["loaded"] = True
    return len(_cache["vulnerabilities"])


async def is_known_exploited(cve_id: str) -> dict | None:
    if not _cache["loaded"]:
        try:
            await refresh_kev_cache()
        except httpx.HTTPError:
            return None
    return _cache["vulnerabilities"].get(cve_id.upper())
