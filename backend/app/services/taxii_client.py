"""
TAXII 2.1 client — pulls indicators from a real TAXII server/collection.

Implemented directly over TAXII's REST API with httpx (rather than pulling
in the `taxii2-client` package) since the protocol is just a handful of
authenticated GET requests with a specific media type. Supports both TAXII
2.1 (`application/taxii+json;version=2.1`) and 2.0 servers by trying 2.1
first and falling back to the 2.0 media type on a 406.

This complements the local-file STIX/CSV/JSON import in `feed.py` (Module
8), which only handles files the analyst already has on disk — this module
is for actively polling a TAXII *server*.
"""
import httpx

from app.services.stix_utils import extract_values_from_bundle

MEDIA_TYPES = [
    "application/taxii+json;version=2.1",
    "application/taxii+json;version=2.0",
]


class TAXIIError(Exception):
    pass


async def _get(client: httpx.AsyncClient, url: str, username: str | None, password: str | None) -> dict:
    auth = (username, password) if username else None
    last_error = None
    for media_type in MEDIA_TYPES:
        try:
            resp = await client.get(url, headers={"Accept": media_type}, auth=auth, timeout=30.0)
            if resp.status_code == 200:
                return resp.json()
            last_error = f"HTTP {resp.status_code} for {url}"
        except httpx.HTTPError as e:
            last_error = str(e)
    raise TAXIIError(last_error or f"Failed to fetch {url}")


async def discover(server_url: str, username: str | None = None, password: str | None = None) -> dict:
    """Hits the TAXII discovery endpoint and returns the server's advertised
    API roots (e.g. {"title": ..., "api_roots": [...]})."""
    url = server_url.rstrip("/") + "/taxii2/"
    async with httpx.AsyncClient() as client:
        return await _get(client, url, username, password)


async def list_collections(api_root_url: str, username: str | None = None, password: str | None = None) -> list[dict]:
    url = api_root_url.rstrip("/") + "/collections/"
    async with httpx.AsyncClient() as client:
        data = await _get(client, url, username, password)
    return data.get("collections", [])


async def pull_indicators(
    api_root_url: str,
    collection_id: str,
    username: str | None = None,
    password: str | None = None,
    added_after: str | None = None,
    limit: int = 500,
) -> list[str]:
    """Pulls STIX indicator objects from a specific collection and returns
    the flat list of extracted IOC values (ready to hand to bulk_import_task)."""
    url = f"{api_root_url.rstrip('/')}/collections/{collection_id}/objects/"
    params = {"limit": limit}
    if added_after:
        params["added_after"] = added_after

    async with httpx.AsyncClient() as client:
        auth = (username, password) if username else None
        data = None
        last_error = None
        for media_type in MEDIA_TYPES:
            try:
                resp = await client.get(url, headers={"Accept": media_type}, params=params, auth=auth, timeout=30.0)
                if resp.status_code == 200:
                    data = resp.json()
                    break
                last_error = f"HTTP {resp.status_code}"
            except httpx.HTTPError as e:
                last_error = str(e)
        if data is None:
            raise TAXIIError(last_error or "TAXII pull failed")

    objects = data.get("objects", [])
    return extract_values_from_bundle(objects)
