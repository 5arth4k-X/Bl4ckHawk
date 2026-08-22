"""
Integration tests that exercise the real FastAPI app via TestClient,
against an isolated SQLite DB per test (see conftest.py). These complement
the pure unit tests by covering full request/response wiring — this is
where the UUID-parsing bug and the Celery-broker-unreachable bug were
actually caught during development, so they're pinned here as regression
tests.
"""
import uuid


def test_health_check(client):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_analyze_ioc_end_to_end(client):
    resp = client.post("/api/ioc/analyze", json={"value": "8.8.8.8"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ioc_type"] == "ipv4"
    assert data["ioc_value"] == "8.8.8.8"
    assert 0 <= data["threat_score"] <= 100
    assert data["severity"] in ("low", "medium", "high", "critical")
    # All 8 source integrations should be present as keys even if their
    # value is None (no API key configured / network unavailable in CI).
    assert set(data["sources"].keys()) == {
        "virustotal", "abuseipdb", "ipinfo", "alienvault_otx", "shodan",
        "malwarebazaar", "reverse_dns", "whois",
    }


def test_analyze_invalid_ioc_returns_422(client):
    resp = client.post("/api/ioc/analyze", json={"value": "not a real ioc!!"})
    assert resp.status_code == 422


def test_recent_iocs_reflects_analyzed_indicator(client):
    client.post("/api/ioc/analyze", json={"value": "1.1.1.1"})
    resp = client.get("/api/ioc/recent")
    assert resp.status_code == 200
    values = [r["ioc_value"] for r in resp.json()]
    assert "1.1.1.1" in values


def test_correlate_accepts_json_array_body(client):
    """Regression test: `values: list[str]` as a bare FastAPI parameter
    must be parsed as a JSON request body (as the frontend sends it via
    axios), not as repeated query parameters."""
    client.post("/api/ioc/analyze", json={"value": "2.2.2.2"})
    resp = client.post("/api/ioc/correlate", json=["2.2.2.2"])
    assert resp.status_code == 200
    body = resp.json()
    assert "nodes" in body and "edges" in body


def test_dashboard_stats_shape(client):
    client.post("/api/ioc/analyze", json={"value": "3.3.3.3"})
    resp = client.get("/api/dashboard/stats")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_iocs_analyzed"] >= 1
    assert len(data["timeline"]) == 14
    # Today's bucket should reflect the IOC we just analyzed.
    assert data["timeline"][-1]["count"] >= 1
    assert "top_countries" in data
    assert "threat_distribution" in data


def test_generate_and_download_report(client):
    """Regression test: report_id (a UUID) must round-trip correctly
    through the download endpoint — this previously failed on
    dialects/paths where the raw string wasn't parsed into uuid.UUID
    before the DB filter."""
    client.post("/api/ioc/analyze", json={"value": "4.4.4.4"})
    gen = client.post("/api/reports/generate/4.4.4.4")
    assert gen.status_code == 200
    report_id = gen.json()["report_id"]
    uuid.UUID(report_id)  # must be a real UUID string

    dl = client.get(f"/api/reports/download/{report_id}")
    assert dl.status_code == 200
    assert dl.headers["content-type"] == "application/pdf"
    assert dl.content[:5] == b"%PDF-"


def test_download_report_invalid_uuid_returns_422(client):
    resp = client.get("/api/reports/download/not-a-uuid")
    assert resp.status_code == 422


def test_download_report_nonexistent_uuid_returns_404(client):
    resp = client.get(f"/api/reports/download/{uuid.uuid4()}")
    assert resp.status_code == 404


def test_generate_report_for_unknown_ioc_returns_404(client):
    resp = client.post("/api/reports/generate/9.9.9.9")
    assert resp.status_code == 404


def test_feed_import_unreachable_broker_returns_503_not_raw_500(client):
    """Regression test: if Celery/Redis is unreachable, the endpoint must
    surface a clean 503 rather than an unhandled 500 traceback."""
    csv_content = b"ioc\n5.5.5.5\n6.6.6.6\n"
    resp = client.post(
        "/api/feed/import",
        files={"file": ("test.csv", csv_content, "text/csv")},
    )
    # In this test environment there's no live Redis, so we expect the
    # graceful-degradation path. If a broker IS reachable (e.g. running
    # inside the full docker-compose stack), 200 with a queued count is
    # equally valid.
    assert resp.status_code in (200, 503)
    if resp.status_code == 503:
        assert "unreachable" in resp.json()["detail"].lower()
    else:
        assert resp.json()["count"] == 2


def test_feed_import_rejects_unsupported_extension(client):
    resp = client.post(
        "/api/feed/import",
        files={"file": ("test.txt", b"whatever", "text/plain")},
    )
    assert resp.status_code == 400


def test_cve_invalid_id_returns_422(client):
    resp = client.get("/api/cve/not-a-cve-id")
    assert resp.status_code == 422
