from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.cve import CVE
from app.schemas.cve import CVEResult
from app.services.validators import is_cve_id
from app.services.nvd import lookup_cve
from app.services.cisa_kev import is_known_exploited

router = APIRouter(prefix="/api/cve", tags=["CVE"])


@router.get("/{cve_id}", response_model=CVEResult)
async def get_cve(cve_id: str, db: Session = Depends(get_db)):
    if not is_cve_id(cve_id):
        raise HTTPException(status_code=422, detail="Not a valid CVE ID, expected format CVE-YYYY-NNNNN")

    cached = db.query(CVE).filter(CVE.cve_id == cve_id.upper()).first()
    kev_entry = await is_known_exploited(cve_id)

    if cached:
        return CVEResult(
            cve_id=cached.cve_id, cvss=cached.cvss, severity=cached.severity,
            description=cached.description, cwe=cached.cwe,
            affected_products=cached.affected_products or [],
            references=cached.references or [],
            in_cisa_kev=bool(kev_entry), published_date=cached.published_date,
        )

    data = await lookup_cve(cve_id)
    if not data:
        raise HTTPException(status_code=404, detail=f"{cve_id} not found in NVD")

    record = CVE(
        cve_id=data["cve_id"], cvss=data["cvss"], severity=data["severity"],
        description=data["description"], cwe=data["cwe"],
        affected_products=data["affected_products"], references=data["references"],
        in_cisa_kev=bool(kev_entry),
        published_date=data["published_date"],
    )
    db.add(record)
    db.commit()

    return CVEResult(**{**data, "in_cisa_kev": bool(kev_entry)})
