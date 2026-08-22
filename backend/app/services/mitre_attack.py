"""
Module 4 — MITRE ATT&CK Mapping.

Prefers a locally cached copy of the real MITRE ATT&CK STIX dataset (built
by `mitre_sync.py`, refreshed periodically via Celery beat — see
`sync_mitre_attack_task` in tasks.py). Falls back to a small curated
reference table so the app works correctly even before the first sync runs
(e.g. fresh install with no network access to GitHub yet).
"""
from app.services import mitre_sync

# ---- Fallback table, used only until the live cache has been synced once ----
FALLBACK_TECHNIQUE_LIBRARY = {
    "T1059": {"name": "Command and Scripting Interpreter", "tactic": "Execution"},
    "T1003": {"name": "OS Credential Dumping", "tactic": "Credential Access"},
    "T1021": {"name": "Remote Services", "tactic": "Lateral Movement"},
    "T1078": {"name": "Valid Accounts", "tactic": "Defense Evasion / Persistence"},
    "T1071": {"name": "Application Layer Protocol", "tactic": "Command and Control"},
    "T1105": {"name": "Ingress Tool Transfer", "tactic": "Command and Control"},
    "T1547": {"name": "Boot or Logon Autostart Execution", "tactic": "Persistence"},
    "T1055": {"name": "Process Injection", "tactic": "Defense Evasion"},
    "T1486": {"name": "Data Encrypted for Impact", "tactic": "Impact"},
    "T1566": {"name": "Phishing", "tactic": "Initial Access"},
}
FALLBACK_FAMILY_TECHNIQUE_MAP = {
    "agenttesla": ["T1059", "T1071", "T1547"],
    "emotet": ["T1566", "T1059", "T1105", "T1071"],
    "trickbot": ["T1003", "T1055", "T1071"],
    "cobaltstrike": ["T1059", "T1071", "T1055", "T1021"],
    "lockbit": ["T1486", "T1078", "T1021"],
    "qakbot": ["T1566", "T1059", "T1105"],
}


def _active_data() -> tuple[dict, dict, bool]:
    """Returns (technique_library, family_technique_map, is_live)."""
    cache = mitre_sync.load_cache()
    if cache and cache.get("techniques"):
        return cache["techniques"], cache["family_technique_map"], True
    return FALLBACK_TECHNIQUE_LIBRARY, FALLBACK_FAMILY_TECHNIQUE_MAP, False


def map_families_to_techniques(malware_families: list[str]) -> dict:
    """Returns matched techniques (with detail), a flat detection-
    recommendation list, and whether this came from the live-synced MITRE
    dataset or the built-in fallback table."""
    technique_library, family_map, is_live = _active_data()

    technique_ids: set[str] = set()
    for family in malware_families:
        key = family.lower().replace(" ", "").replace("-", "")
        technique_ids.update(family_map.get(key, []))

    techniques = [
        {"id": tid, **technique_library[tid]}
        for tid in sorted(technique_ids)
        if tid in technique_library
    ]

    recommendations = [
        f"Monitor for {t['name']} ({t['id']}) under the {t['tactic']} tactic"
        for t in techniques
    ]

    return {
        "techniques": techniques,
        "recommendations": recommendations,
        "data_source": "live MITRE ATT&CK sync" if is_live else "built-in fallback table (run mitre_sync to update)",
    }
