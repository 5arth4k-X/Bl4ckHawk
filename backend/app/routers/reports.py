import uuid

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.ioc import IOC
from app.models.report import Report
from app.services.report_generator import generate_report
from app.services.mitre_attack import map_families_to_techniques

router = APIRouter(prefix="/api/reports", tags=["Reports"])


@router.get("")
def list_reports(limit: int = 50, db: Session = Depends(get_db)):
    """Module 9: browse previously generated PDF reports (newest first)."""
    records = db.query(Report).order_by(Report.generated_on.desc()).limit(limit).all()
    return [
        {
            "id": str(r.id),
            "report_name": r.report_name,
            "ioc": r.ioc,
            "generated_on": r.generated_on,
        }
        for r in records
    ]


@router.post("/generate/{ioc_value}")
async def generate_ioc_report(ioc_value: str, db: Session = Depends(get_db)):
    record = (
        db.query(IOC)
        .filter(IOC.ioc_value == ioc_value)
        .order_by(IOC.timestamp.desc())
        .first()
    )
    if not record:
        raise HTTPException(status_code=404, detail="IOC not found — run /api/ioc/analyze first")

    # Reconstruct the real MITRE ATT&CK mapping from the malware families
    # stored on the IOC record, rather than leaving the report's mapping
    # section empty — this is what actually drives the report's
    # "Recommendations" section.
    mitre = map_families_to_techniques(record.tags or [])

    enrichment_result = {
        "ioc_type": record.ioc_type,
        "ioc_value": record.ioc_value,
        "threat_score": record.threat_score,
        "severity": record.severity,
        "sources": record.source_summary or {},
        "sources_used": [k for k, v in (record.source_summary or {}).items() if v],
        "mitre_attack": {"techniques": mitre["techniques"], "recommendations": mitre["recommendations"]},
        "methodology": (
            "Weighted blend of VirusTotal detection ratio (40%), AbuseIPDB confidence "
            "score (30%), and MalwareBazaar match (20%), renormalized to sources "
            "actually available, plus a bounded boost for active OTX pulses / known "
            "Shodan vulnerabilities. See docs/architecture.md for full detail."
        ),
    }

    filepath = generate_report(enrichment_result)

    report = Report(report_name=f"Report - {ioc_value}", ioc=ioc_value, pdf_path=filepath)
    db.add(report)
    db.commit()

    return {"report_id": str(report.id), "pdf_path": filepath}


@router.get("/download/{report_id}")
def download_report(report_id: str, db: Session = Depends(get_db)):
    try:
        report_uuid = uuid.UUID(report_id)
    except ValueError:
        raise HTTPException(status_code=422, detail="report_id must be a valid UUID")

    report = db.query(Report).filter(Report.id == report_uuid).first()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    return FileResponse(report.pdf_path, media_type="application/pdf", filename=report.report_name + ".pdf")
