"""Regression tests for the second audit pass fix to Module 8: feed
import used to return only a count and queue everything into Celery with
no way to see what was actually parsed. Now indicators are created as
visible `pending` records synchronously and returned in the response.
"""
from app.database import get_db
from app.models.ioc import IOC


def _get_test_db(client):
    override = client.app.dependency_overrides[get_db]
    return next(override())


def test_import_returns_parsed_indicators_immediately(client):
    csv_content = b"ioc\n5.5.5.5\nnot-a-real-ioc!!!\n6.6.6.6\n"
    resp = client.post("/api/feed/import", files={"file": ("test.csv", csv_content, "text/csv")})

    assert resp.status_code in (200, 503)  # 503 only if the test env's broker really is unreachable
    if resp.status_code == 200:
        data = resp.json()
        assert data["count"] == 2
        values = {i["ioc_value"] for i in data["indicators"]}
        assert values == {"5.5.5.5", "6.6.6.6"}
        assert all(i["status"] == "pending" for i in data["indicators"])

    # Regardless of whether queuing to Celery succeeded, the records
    # themselves must already exist and be visible — that's the actual
    # fix; queuing is a separate concern handled by the 503 path.
    db = _get_test_db(client)
    stored = {r.ioc_value for r in db.query(IOC).filter(IOC.origin == "feed_import").all()}
    assert stored == {"5.5.5.5", "6.6.6.6"}


def test_import_reports_invalid_lines_with_reasons(client):
    csv_content = b"ioc\nnot-a-real-ioc!!!\n"
    resp = client.post("/api/feed/import", files={"file": ("test.csv", csv_content, "text/csv")})
    assert resp.status_code in (200, 503)
    if resp.status_code == 200:
        data = resp.json()
        assert data["invalid_count"] == 1
        assert data["invalid"][0]["value"] == "not-a-real-ioc!!!"
        assert "reason" in data["invalid"][0]


def test_recent_can_filter_by_origin(client):
    csv_content = b"ioc\n7.7.7.7\n"
    client.post("/api/feed/import", files={"file": ("test.csv", csv_content, "text/csv")})

    resp = client.get("/api/ioc/recent?origin=feed_import")
    assert resp.status_code == 200
    assert any(r["ioc_value"] == "7.7.7.7" for r in resp.json())

    resp_manual = client.get("/api/ioc/recent?origin=manual")
    assert resp_manual.status_code == 200
    assert all(r["ioc_value"] != "7.7.7.7" for r in resp_manual.json())


def test_by_ids_returns_requested_batch_in_order(client):
    db = _get_test_db(client)
    a = IOC(ioc_type="ipv4", ioc_value="8.8.4.4", origin="feed_import", status="pending")
    b = IOC(ioc_type="ipv4", ioc_value="8.8.8.8", origin="feed_import", status="enriched", threat_score=10, severity="low")
    db.add_all([a, b])
    db.commit()
    db.refresh(a)
    db.refresh(b)

    resp = client.get(f"/api/ioc/by-ids?ids={b.id},{a.id}")
    assert resp.status_code == 200
    data = resp.json()
    assert [r["ioc_value"] for r in data] == ["8.8.8.8", "8.8.4.4"]
    assert data[0]["status"] == "enriched"
    assert data[1]["status"] == "pending"
