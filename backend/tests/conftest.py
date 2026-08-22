import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.main as main_module
from app.database import get_db, Base
from app.models import ioc, cve, report, cache  # noqa: F401 — register models on Base.metadata
from app.services import report_generator, enrichment


async def _stub_lookup(ioc_type, ioc_value):
    """Stand-in for every Module 2 source integration during tests. Real
    network calls to VirusTotal/AbuseIPDB/IPinfo/etc. would make the suite
    slow, flaky, and dependent on API keys/live third-party services being
    reachable — none of which should be a precondition for CI. The
    scoring/correlation/enrichment *logic* is exercised directly and
    thoroughly in test_scoring.py / test_mitre_attack.py instead."""
    return None


@pytest.fixture()
def client(tmp_path, monkeypatch):
    """A TestClient wired against a fresh, isolated SQLite DB per test via
    FastAPI's dependency_overrides — the idiomatic way to swap out get_db
    for tests without touching the app's real global engine/session."""
    db_path = tmp_path / "test.db"
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    main_module.app.dependency_overrides[get_db] = override_get_db

    # report_generator.REPORTS_DIR is read once at module import time, so
    # patch the attribute directly rather than relying on the env var.
    monkeypatch.setattr(report_generator, "REPORTS_DIR", str(tmp_path / "reports"))

    # Stub out every external source integration (see _stub_lookup above).
    for source_name in list(enrichment.SOURCE_MODULES.keys()):
        monkeypatch.setitem(enrichment.SOURCE_MODULES, source_name, _stub_lookup)

    with TestClient(main_module.app) as test_client:
        yield test_client

    main_module.app.dependency_overrides.clear()
    engine.dispose()
