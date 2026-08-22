from fastapi import APIRouter, Query

from app.services.mitre_attack import _active_data, map_families_to_techniques

router = APIRouter(prefix="/api/mitre", tags=["MITRE ATT&CK"])


@router.get("/techniques")
def list_techniques():
    """Module 4: full technique library currently in use (live-synced MITRE
    ATT&CK STIX dataset if a sync has completed, otherwise the built-in
    fallback table), grouped by tactic."""
    technique_library, family_map, is_live = _active_data()

    by_tactic: dict[str, list[dict]] = {}
    for tid, t in technique_library.items():
        by_tactic.setdefault(t["tactic"], []).append({"id": tid, "name": t["name"]})
    for techniques in by_tactic.values():
        techniques.sort(key=lambda t: t["id"])

    return {
        "data_source": "live MITRE ATT&CK sync" if is_live else "built-in fallback table (run mitre_sync to update)",
        "is_live": is_live,
        "technique_count": len(technique_library),
        "malware_family_count": len(family_map),
        "tactics": [
            {"tactic": tactic, "techniques": techniques}
            for tactic, techniques in sorted(by_tactic.items())
        ],
    }


@router.get("/map")
def map_families(families: str = Query(..., description="Comma-separated malware family names")):
    """Module 4: map a set of malware family names (as tagged on an IOC)
    to their known MITRE ATT&CK techniques."""
    family_list = [f.strip() for f in families.split(",") if f.strip()]
    return map_families_to_techniques(family_list)
