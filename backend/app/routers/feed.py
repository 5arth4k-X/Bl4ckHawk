import csv
import io
import json

from fastapi import APIRouter, UploadFile, File, HTTPException, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.ioc import IOC
from app.tasks import bulk_import_task
from app.services import taxii_client
from app.services.stix_utils import extract_values_from_bundle
from app.services.validators import classify_ioc, InvalidIOCError

router = APIRouter(prefix="/api/feed", tags=["Feed Import"])

SUPPORTED_EXTENSIONS = (".csv", ".json", ".stix", ".stix2")


def _create_pending_records(db: Session, values: list[str], origin: str) -> dict:
    """Classifies every raw value and immediately creates a `status="pending"`
    IOC row for each valid one — synchronously, before anything is handed
    off to Celery — so the caller (and the Feed Import UI) can see exactly
    what was parsed and queued right away, rather than only finding out
    once background enrichment happens to finish sometime later.
    """
    created: list[IOC] = []
    invalid: list[dict] = []
    seen_in_batch: set[str] = set()

    for raw in values:
        try:
            ioc_type, ioc_value = classify_ioc(raw)
        except InvalidIOCError as e:
            invalid.append({"value": raw, "reason": str(e)})
            continue

        dedup_key = f"{ioc_type}:{ioc_value}"
        if dedup_key in seen_in_batch:
            continue
        seen_in_batch.add(dedup_key)

        record = IOC(ioc_type=ioc_type, ioc_value=ioc_value, origin=origin, status="pending")
        db.add(record)
        created.append(record)

    db.commit()
    for record in created:
        db.refresh(record)

    return {"created": created, "invalid": invalid}


def _queue_for_enrichment(record_ids: list[str]) -> None:
    """Queues background enrichment for a batch of already-created IOC
    records, raising a clean HTTP 503 instead of a raw 500 if Celery's
    broker (Redis) isn't reachable — e.g. the API container is up but the
    broker/worker containers aren't. The records themselves are already
    committed and visible (status="pending") regardless of whether this
    succeeds.
    """
    if not record_ids:
        return
    try:
        bulk_import_task.delay(record_ids)
    except Exception as e:
        raise HTTPException(
            status_code=503,
            detail=(
                "Indicators were saved (status=pending) but could not be queued for "
                f"background enrichment — the task queue (Redis/Celery) appears to be "
                f"unreachable: {e}. They'll stay pending until a worker is available "
                f"and the import is retried."
            ),
        )


def _summarize(created: list[IOC], invalid: list[dict]) -> dict:
    return {
        "status": "queued" if created else "empty",
        "count": len(created),
        "invalid_count": len(invalid),
        "indicators": [
            {"id": str(r.id), "ioc_type": r.ioc_type, "ioc_value": r.ioc_value, "status": r.status}
            for r in created
        ],
        "invalid": invalid,
    }


def _parse_csv(raw: bytes) -> list[str]:
    text = raw.decode("utf-8-sig", errors="ignore")
    reader = csv.reader(io.StringIO(text))
    values = []
    for row in reader:
        if row:
            values.append(row[0].strip())
    # Drop an obvious header row like "ioc" / "indicator" / "value"
    if values and values[0].lower() in ("ioc", "indicator", "value", "ioc_value"):
        values = values[1:]
    return [v for v in values if v]


def _parse_json_or_stix(raw: bytes) -> list[str]:
    data = json.loads(raw.decode("utf-8"))

    # Plain JSON array of strings or {"iocs": [...]}
    if isinstance(data, list):
        return [str(v).strip() for v in data if v]
    if isinstance(data, dict) and "iocs" in data:
        return [str(v).strip() for v in data["iocs"] if v]

    # STIX 2.x bundle support: extract indicator pattern values, e.g.
    # "[ipv4-addr:value = '1.2.3.4']" -> "1.2.3.4"
    if isinstance(data, dict) and data.get("type") == "bundle":
        return extract_values_from_bundle(data.get("objects", []))

    raise ValueError("Unrecognized JSON/STIX structure")


@router.post("/import")
async def import_feed(file: UploadFile = File(...), db: Session = Depends(get_db)):
    """Module 8 — bulk import IOCs from CSV, JSON, or a STIX 2.x bundle.
    Every parsed indicator is created immediately as a pending IOC record
    and queued for async enrichment via Celery, so the upload responds
    right away regardless of feed size — but unlike a bare "queued" count,
    the caller gets back exactly which indicators were recognized (and
    which lines failed to parse), so nothing is invisible after upload.
    """
    if not file.filename.lower().endswith(SUPPORTED_EXTENSIONS):
        raise HTTPException(status_code=400, detail=f"Unsupported file type. Use one of {SUPPORTED_EXTENSIONS}")

    raw = await file.read()

    try:
        if file.filename.lower().endswith(".csv"):
            values = _parse_csv(raw)
        else:
            values = _parse_json_or_stix(raw)
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as e:
        raise HTTPException(status_code=422, detail=f"Failed to parse feed: {e}")

    if not values:
        raise HTTPException(status_code=422, detail="No indicators found in file")

    result = _create_pending_records(db, values, origin="feed_import")
    _queue_for_enrichment([str(r.id) for r in result["created"]])

    return _summarize(result["created"], result["invalid"])


class TAXIIDiscoverRequest(BaseModel):
    server_url: str
    username: str | None = None
    password: str | None = None


class TAXIIPullRequest(BaseModel):
    api_root_url: str
    collection_id: str
    username: str | None = None
    password: str | None = None
    added_after: str | None = None


@router.post("/taxii/discover")
async def taxii_discover(payload: TAXIIDiscoverRequest):
    """Discover a TAXII server's API roots, then list collections for each
    one — lets the analyst pick a collection without knowing its ID upfront.
    """
    try:
        discovery = await taxii_client.discover(payload.server_url, payload.username, payload.password)
        api_roots = discovery.get("api_roots", [])
        collections_by_root = {}
        for root in api_roots:
            try:
                collections_by_root[root] = await taxii_client.list_collections(root, payload.username, payload.password)
            except taxii_client.TAXIIError:
                collections_by_root[root] = []
        return {"title": discovery.get("title"), "api_roots": collections_by_root}
    except taxii_client.TAXIIError as e:
        raise HTTPException(status_code=502, detail=f"TAXII discovery failed: {e}")


@router.post("/taxii/pull")
async def taxii_pull(payload: TAXIIPullRequest, db: Session = Depends(get_db)):
    """Pull indicators from a specific TAXII collection, create them as
    pending IOC records immediately, and queue them for async enrichment —
    same visible-immediately behavior as a local file import."""
    try:
        values = await taxii_client.pull_indicators(
            payload.api_root_url, payload.collection_id,
            payload.username, payload.password, payload.added_after,
        )
    except taxii_client.TAXIIError as e:
        raise HTTPException(status_code=502, detail=f"TAXII pull failed: {e}")

    if not values:
        return {"status": "empty", "count": 0, "invalid_count": 0, "indicators": [], "invalid": []}

    result = _create_pending_records(db, values, origin="taxii")
    _queue_for_enrichment([str(r.id) for r in result["created"]])

    return _summarize(result["created"], result["invalid"])
