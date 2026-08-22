from collections import Counter
from datetime import timedelta

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.database import get_db
from app.models.ioc import IOC
from app.models.cve import CVE
from app.time_utils import utcnow

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])

TIMELINE_DAYS = 14


@router.get("/stats")
def stats(db: Session = Depends(get_db)):
    total_iocs = db.query(func.count(IOC.id)).scalar() or 0

    severity_counts = dict(
        db.query(IOC.severity, func.count(IOC.id)).group_by(IOC.severity).all()
    )

    critical_threats = (
        db.query(IOC)
        .filter(IOC.severity == "critical")
        .order_by(IOC.timestamp.desc())
        .limit(10)
        .all()
    )

    all_tags: list[str] = []
    all_iocs_with_data = db.query(IOC.tags, IOC.source_summary, IOC.timestamp).all()

    country_counter: Counter = Counter()
    daily_counter: Counter = Counter()

    since = utcnow() - timedelta(days=TIMELINE_DAYS)

    for tags, source_summary, timestamp in all_iocs_with_data:
        all_tags.extend(tags or [])

        # Threat Distribution / Country Heatmap data — pull country out of
        # the cached ipinfo result for each analyzed IOC.
        ipinfo = (source_summary or {}).get("ipinfo") if source_summary else None
        if ipinfo and ipinfo.get("country"):
            country_counter[ipinfo["country"]] += 1

        # Timeline Graphs data — bucket by day for the last TIMELINE_DAYS days.
        if timestamp and timestamp >= since:
            daily_counter[timestamp.date().isoformat()] += 1

    top_families = Counter(all_tags).most_common(10)
    top_countries = country_counter.most_common(10)

    # Fill in every day in the window (even zero-count days) so the
    # frontend gets a continuous line rather than gaps.
    timeline = []
    for i in range(TIMELINE_DAYS - 1, -1, -1):
        day = (utcnow() - timedelta(days=i)).date().isoformat()
        timeline.append({"date": day, "count": daily_counter.get(day, 0)})

    latest_cves = db.query(CVE).order_by(CVE.published_date.desc()).limit(10).all()
    kev_cves = db.query(CVE).filter(CVE.in_cisa_kev.is_(True)).limit(10).all()

    return {
        "total_iocs_analyzed": total_iocs,
        "threat_distribution": severity_counts,
        "critical_threats": [
            {"ioc_value": c.ioc_value, "threat_score": c.threat_score, "timestamp": c.timestamp}
            for c in critical_threats
        ],
        "top_malware_families": [{"family": f, "count": c} for f, c in top_families],
        "top_countries": [{"country": c, "count": n} for c, n in top_countries],
        "timeline": timeline,
        "latest_cves": [{"cve_id": c.cve_id, "cvss": c.cvss, "severity": c.severity} for c in latest_cves],
        "recently_exploited": [{"cve_id": c.cve_id, "cvss": c.cvss} for c in kev_cves],
    }
