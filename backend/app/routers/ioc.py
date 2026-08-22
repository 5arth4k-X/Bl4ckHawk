import uuid

from app.time_utils import utcnow

from fastapi import APIRouter, Depends, HTTPException, Request, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.ioc import IOC
from app.schemas.ioc import IOCLookupRequest, IOCResult
from app.services.validators import classify_ioc, InvalidIOCError
from app.services.enrichment import enrich_ioc
from app.services.correlation import correlate
from app.services.mitre_attack import map_families_to_techniques
from app.rate_limit import limiter

router = APIRouter(prefix="/api/ioc", tags=["IOC"])


def _to_result(r: IOC) -> IOCResult:
    return IOCResult(
        id=r.id, ioc_type=r.ioc_type, ioc_value=r.ioc_value,
        threat_score=r.threat_score or 0, severity=r.severity or "low",
        sources=r.source_summary or {}, tags=r.tags or [],
        # Malware families are persisted on the IOC record; MITRE mapping
        # itself isn't stored, so recompute it from those tags (cheap —
        # pure in-memory lookup, no external calls) rather than dropping
        # it here the way the response used to.
        mitre_attack=map_families_to_techniques(r.tags or []) if r.tags else None,
        origin=r.origin or "manual",
        status=r.status or "enriched",
        timestamp=r.timestamp,
    )


@router.post("/analyze", response_model=IOCResult)
@limiter.limit("20/minute")  # each call fans out to 8 external sources — keep it well under their own rate limits
async def analyze_ioc(request: Request, payload: IOCLookupRequest, db: Session = Depends(get_db)):
    """Module 1 + 2 + 6: validate, enrich from every configured source,
    score, and persist the result."""
    try:
        ioc_type, ioc_value = classify_ioc(payload.value)
    except InvalidIOCError as e:
        raise HTTPException(status_code=422, detail=str(e))

    enrichment = await enrich_ioc(ioc_type, ioc_value)

    record = IOC(
        ioc_type=ioc_type,
        ioc_value=ioc_value,
        source_summary=enrichment["sources"],
        threat_score=enrichment["threat_score"],
        severity=enrichment["severity"],
        tags=enrichment["malware_families"],
        origin="manual",
        status="enriched",
        timestamp=utcnow(),
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    return IOCResult(
        id=record.id,
        ioc_type=ioc_type,
        ioc_value=ioc_value,
        threat_score=enrichment["threat_score"],
        severity=enrichment["severity"],
        sources=enrichment["sources"],
        tags=enrichment["malware_families"],
        mitre_attack=enrichment["mitre_attack"],
        origin="manual",
        status="enriched",
        timestamp=record.timestamp,
    )


@router.get("/recent", response_model=list[IOCResult])
def recent_iocs(limit: int = 20, origin: str | None = None, db: Session = Depends(get_db)):
    query = db.query(IOC)
    if origin:
        query = query.filter(IOC.origin == origin)
    records = query.order_by(IOC.timestamp.desc()).limit(limit).all()
    return [_to_result(r) for r in records]


@router.get("/by-ids", response_model=list[IOCResult])
def iocs_by_ids(ids: str = Query(..., description="Comma-separated IOC record UUIDs"), db: Session = Depends(get_db)):
    """Look up a specific batch of IOC records by id — used by the Feed
    Import UI to poll exactly the indicators it just queued and watch
    each one flip from pending to enriched, instead of guessing from the
    global /recent feed."""
    try:
        id_list = [uuid.UUID(i.strip()) for i in ids.split(",") if i.strip()]
    except ValueError:
        raise HTTPException(status_code=422, detail="ids must be a comma-separated list of UUIDs")

    if not id_list:
        return []

    records = db.query(IOC).filter(IOC.id.in_(id_list)).all()
    by_id = {str(r.id): r for r in records}
    # Preserve the order the caller asked for.
    return [_to_result(by_id[str(i)]) for i in id_list if str(i) in by_id]


@router.post("/correlate")
def correlate_iocs(values: list[str], db: Session = Depends(get_db)):
    """Module 5: correlate a set of indicators against stored history."""
    return correlate(db, values)
