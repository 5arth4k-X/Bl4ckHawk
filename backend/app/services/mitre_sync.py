"""
Live sync of the official MITRE ATT&CK Enterprise dataset (STIX 2.1 bundle),
replacing the curated reference table with real, complete technique and
malware-family-to-technique mappings.

Source: https://github.com/mitre-attack/attack-stix-data (MITRE's own
canonical, versioned export of attack.mitre.org — no API key required).

Run via `python -m app.services.mitre_sync` for a one-off refresh, or let
the Celery beat schedule (see celery_app.py) call `sync_mitre_attack_task`
periodically. Until the first successful sync, `mitre_attack.py` falls back
to its small curated table so the app works out of the box.
"""
import json
import os

import httpx

STIX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
CACHE_PATH = os.getenv("MITRE_CACHE_PATH", "/app/data/mitre_attack_cache.json")


def _external_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def _build_cache(bundle_objects: list[dict]) -> dict:
    techniques: dict[str, dict] = {}
    tactic_shortname_to_label = {}

    # x-mitre-tactic objects give us human-readable tactic names keyed by shortname
    for obj in bundle_objects:
        if obj.get("type") == "x-mitre-tactic":
            tactic_shortname_to_label[obj.get("x_mitre_shortname")] = obj.get("name")

    attack_pattern_by_stix_id: dict[str, str] = {}  # stix id -> Txxxx
    for obj in bundle_objects:
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        tid = _external_id(obj)
        if not tid:
            continue
        attack_pattern_by_stix_id[obj["id"]] = tid
        phase_names = [p.get("phase_name") for p in obj.get("kill_chain_phases", [])]
        tactics = [tactic_shortname_to_label.get(p, p) for p in phase_names]
        techniques[tid] = {
            "name": obj.get("name"),
            "tactic": " / ".join(t for t in tactics if t) or "Unknown",
        }

    # malware/tool STIX id -> lowercase name (for family-name matching)
    software_name_by_stix_id: dict[str, str] = {}
    for obj in bundle_objects:
        if obj.get("type") in ("malware", "tool") and not obj.get("revoked"):
            software_name_by_stix_id[obj["id"]] = obj.get("name", "").lower()
            for alias in obj.get("x_mitre_aliases", []) or []:
                software_name_by_stix_id.setdefault(alias.lower(), obj.get("name", "").lower())

    family_technique_map: dict[str, set] = {}
    for obj in bundle_objects:
        if obj.get("type") != "relationship" or obj.get("relationship_type") != "uses":
            continue
        source_ref = obj.get("source_ref", "")
        target_ref = obj.get("target_ref", "")
        if not source_ref.startswith(("malware--", "tool--")):
            continue
        family_name = software_name_by_stix_id.get(source_ref)
        tid = attack_pattern_by_stix_id.get(target_ref)
        if family_name and tid:
            key = family_name.replace(" ", "").replace("-", "")
            family_technique_map.setdefault(key, set()).add(tid)

    return {
        "techniques": techniques,
        "family_technique_map": {k: sorted(v) for k, v in family_technique_map.items()},
    }


async def sync_mitre_attack() -> dict:
    """Fetch the live STIX bundle, rebuild the local cache file, and return
    a small summary (counts) for logging/inspection."""
    async with httpx.AsyncClient(timeout=60.0) as client:
        resp = await client.get(STIX_URL, headers={"User-Agent": "Bl4ckHawk-MITRE-Sync"})
        resp.raise_for_status()
        bundle = resp.json()

    cache = _build_cache(bundle.get("objects", []))

    os.makedirs(os.path.dirname(CACHE_PATH), exist_ok=True)
    with open(CACHE_PATH, "w") as f:
        json.dump(cache, f)

    return {
        "techniques_cached": len(cache["techniques"]),
        "families_mapped": len(cache["family_technique_map"]),
        "cache_path": CACHE_PATH,
    }


def load_cache() -> dict | None:
    if not os.path.exists(CACHE_PATH):
        return None
    try:
        with open(CACHE_PATH) as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return None


if __name__ == "__main__":
    import asyncio
    result = asyncio.run(sync_mitre_attack())
    print(f"Synced {result['techniques_cached']} techniques, "
          f"{result['families_mapped']} malware-family mappings -> {result['cache_path']}")
