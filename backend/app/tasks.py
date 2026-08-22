import asyncio
import uuid

from app.celery_app import celery_app
from app.database import SessionLocal
from app.models.ioc import IOC
from app.services.enrichment import enrich_ioc
from app.services.cisa_kev import refresh_kev_cache
from app.services.mitre_sync import sync_mitre_attack


@celery_app.task(name="app.tasks.refresh_kev_task")
def refresh_kev_task():
    return asyncio.run(refresh_kev_cache())


@celery_app.task(name="app.tasks.sync_mitre_attack_task")
def sync_mitre_attack_task():
    """Module 4 — refreshes the local MITRE ATT&CK STIX cache from the
    official GitHub-hosted dataset. Scheduled weekly by Celery beat since
    MITRE updates ATT&CK a few times a year, not daily.
    """
    return asyncio.run(sync_mitre_attack())


@celery_app.task(name="app.tasks.enrich_ioc_task")
def enrich_ioc_task(record_id: str):
    """Module 8 — IOC Feed Import: enrich a single already-created IOC
    record in the background so bulk CSV/JSON/STIX/TAXII imports don't
    block the request. The placeholder row (status="pending") is created
    synchronously by the API before this task is queued, precisely so the
    caller — and the Feed Import UI — can see immediately what was queued
    instead of only finding out once this finishes."""
    db = SessionLocal()
    try:
        record = db.query(IOC).filter(IOC.id == uuid.UUID(record_id)).first()
        if not record:
            return {"status": "missing", "record_id": record_id}

        result = asyncio.run(enrich_ioc(record.ioc_type, record.ioc_value))

        record.source_summary = result["sources"]
        record.threat_score = result["threat_score"]
        record.severity = result["severity"]
        record.tags = result["malware_families"]
        record.status = "enriched"
        db.commit()
        return {"value": record.ioc_value, "status": "enriched", "threat_score": result["threat_score"]}
    except Exception as e:
        db.rollback()
        record = db.query(IOC).filter(IOC.id == uuid.UUID(record_id)).first()
        if record:
            record.status = "failed"
            db.commit()
        return {"status": "failed", "record_id": record_id, "error": str(e)}
    finally:
        db.close()


@celery_app.task(name="app.tasks.bulk_import_task")
def bulk_import_task(record_ids: list[str]):
    """Fan out enrichment for a bulk-imported IOC feed (Module 8). The
    records themselves already exist (status="pending") by the time this
    runs — this task just queues per-record enrichment."""
    for record_id in record_ids:
        enrich_ioc_task.delay(record_id)
    return {"queued": len(record_ids)}
