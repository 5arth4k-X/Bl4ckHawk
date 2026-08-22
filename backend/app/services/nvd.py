"""NVD CVE API integration — Module 3: CVE Intelligence."""
from app.config import settings
from app.services.http_client import get_json, ProviderError

BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _extract_cvss(metrics: dict) -> tuple[float | None, str | None]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if key in metrics and metrics[key]:
            m = metrics[key][0]["cvssData"]
            return m.get("baseScore"), m.get("baseSeverity", m.get("severity"))
    return None, None


async def lookup_cve(cve_id: str) -> dict | None:
    headers = {"apiKey": settings.NVD_API_KEY} if settings.NVD_API_KEY else None

    try:
        data = await get_json(BASE_URL, headers=headers, params={"cveId": cve_id.upper()})
    except ProviderError:
        return None

    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return None

    cve = vulns[0]["cve"]
    descriptions = cve.get("descriptions", [])
    description = next((d["value"] for d in descriptions if d["lang"] == "en"), "")

    cvss_score, severity = _extract_cvss(cve.get("metrics", {}))

    weaknesses = cve.get("weaknesses", [])
    cwe = None
    if weaknesses:
        desc = weaknesses[0].get("description", [])
        cwe = desc[0]["value"] if desc else None

    configurations = cve.get("configurations", [])
    affected_products = []
    for config in configurations:
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if match.get("vulnerable"):
                    affected_products.append(match.get("criteria"))

    return {
        "cve_id": cve.get("id"),
        "cvss": cvss_score,
        "severity": severity,
        "description": description,
        "cwe": cwe,
        "affected_products": affected_products[:20],
        "references": [r.get("url") for r in cve.get("references", [])],
        "published_date": cve.get("published"),
    }
