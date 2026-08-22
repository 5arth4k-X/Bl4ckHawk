"""
Module 5 — Threat Correlation Engine.

Given a set of related indicators (hash, domain, IP), looks across
previously-enriched IOCs stored in Postgres to surface shared malware
families, tags, and infrastructure — and builds the node/edge graph the
frontend renders as an interactive relationship graph.

Two independent correlation dimensions are combined:

1. Malware family / actor tags (from MalwareBazaar's signature field and
   AlienVault OTX's per-indicator malware_families field). This is a
   genuine "these two indicators are part of the same campaign" signal.
2. Shared infrastructure — same hosting org/ASN (IPinfo) or the same
   WHOIS registrant org — which is what actually links things hosted on
   the same provider (Cloudflare, Microsoft/Azure, etc.) even when they
   have no malware-family tag in common at all. Without this dimension,
   IPs on huge multi-tenant infrastructure almost never share a malware
   tag and the graph looks "empty" for them even when they're related.

A tag/org shared by an unusually large slice of the compared set is
flagged as "common" rather than silently included or silently dropped —
e.g. a public DNS resolver referenced across many unrelated OTX pulses
would otherwise look like it's the connective tissue of every campaign in
the graph. Flagging it lets the analyst judge for themselves instead of
either hiding the signal or presenting it as equally meaningful as a tight
2-indicator link.
"""
from sqlalchemy.orm import Session

from app.models.ioc import IOC

# If a tag/org links more than this fraction of the compared indicators,
# it's flagged as likely-coincidental/common infrastructure rather than a
# genuine campaign link (still shown — just labeled).
COMMON_THRESHOLD_RATIO = 0.6
COMMON_MIN_MEMBERS = 3


def _norm(value: str) -> str:
    return " ".join(value.strip().lower().split())


def _infra_key(record: IOC) -> list[tuple[str, str]]:
    """Returns [(kind, normalized org name), ...] for whatever hosting/
    registration org info is available on this record's stored source
    results."""
    sources = record.source_summary or {}
    keys = []

    ipinfo = sources.get("ipinfo") or {}
    org = ipinfo.get("org")
    if org and not ipinfo.get("error"):
        keys.append(("ASN/org", _norm(org)))

    whois = sources.get("whois") or {}
    if whois.get("found") and whois.get("org"):
        keys.append(("registrant org", _norm(whois["org"])))

    return keys


def correlate(db: Session, ioc_values: list[str]) -> dict:
    records = db.query(IOC).filter(IOC.ioc_value.in_(ioc_values)).all()

    nodes = []
    edges = []
    family_groups: dict[str, dict] = {}   # display_tag -> {"members": set(), "kind": "malware_family"}
    infra_groups: dict[str, dict] = {}    # "ASN/org: google llc" -> {"members": set(), "kind": "infrastructure"}

    matched_values = {r.ioc_value for r in records}
    unmatched = [v for v in ioc_values if v not in matched_values]

    for record in records:
        nodes.append({
            "id": record.ioc_value,
            "type": record.ioc_type,
            "severity": record.severity,
            "threat_score": record.threat_score,
            "status": record.status,
        })

        for tag in (record.tags or []):
            key = _norm(tag)
            if not key:
                continue
            group = family_groups.setdefault(key, {"display": tag, "members": set(), "kind": "malware_family"})
            group["members"].add(record.ioc_value)

        for kind, org_key in _infra_key(record):
            key = f"{kind}:{org_key}"
            group = infra_groups.setdefault(key, {"display": f"{kind}: {org_key}", "members": set(), "kind": "infrastructure"})
            group["members"].add(record.ioc_value)

    def build_edges(groups: dict) -> list[dict]:
        out = []
        total = max(len(records), 1)
        for group in groups.values():
            members = sorted(group["members"])
            if len(members) < 2:
                continue
            is_common = len(members) >= COMMON_MIN_MEMBERS and (len(members) / total) >= COMMON_THRESHOLD_RATIO
            for i in range(len(members)):
                for j in range(i + 1, len(members)):
                    out.append({
                        "source": members[i],
                        "target": members[j],
                        "via": group["display"],
                        "kind": group["kind"],
                        "common": is_common,
                    })
        return out

    edges = build_edges(family_groups) + build_edges(infra_groups)

    def summarize(groups: dict) -> list[dict]:
        total = max(len(records), 1)
        return [
            {
                "label": g["display"],
                "members": sorted(g["members"]),
                "common": len(g["members"]) >= COMMON_MIN_MEMBERS and (len(g["members"]) / total) >= COMMON_THRESHOLD_RATIO,
            }
            for g in groups.values()
            if len(g["members"]) > 1
        ]

    return {
        "nodes": nodes,
        "edges": edges,
        "unmatched": unmatched,  # indicators the caller listed that have no analysis history at all
        "shared_malware_families": summarize(family_groups),
        "shared_infrastructure": summarize(infra_groups),
        # Kept for backward compatibility with any existing consumers.
        "likely_campaigns": [g["display"] for g in family_groups.values() if len(g["members"]) > 1],
    }
