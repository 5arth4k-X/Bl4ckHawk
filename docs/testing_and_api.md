# API & Testing

## Interactive API docs

Once the backend is running, the full interactive Swagger UI (every
endpoint, request/response schema, "try it out") is at:

```
http://localhost:8000/docs
```

or the raw OpenAPI schema at `http://localhost:8000/openapi.json`.

## Running the test suite

```bash
cd backend
pip install -r requirements.txt
DATABASE_URL="sqlite:///:memory:" pytest -v
```

41 unit tests cover:
- `test_validators.py` — Module 1 IOC classification (all 8 supported types, plus invalid input)
- `test_scoring.py` — Module 6 threat scoring formula, including the renormalization behavior when sources are missing
- `test_mitre_attack.py` — Module 4 mapping, both the fallback table and the live-cache-takes-priority behavior
- `test_stix_utils.py` / `test_feed_import.py` — Module 8 CSV/JSON/STIX parsing

These are pure unit tests against business logic (no live network calls,
no live database) so they run in ~2 seconds and don't require API keys or
Postgres/Redis to be running.

## Manually syncing MITRE ATT&CK data

The Celery beat schedule refreshes this weekly, but you can force an
immediate sync (useful right after first install, or to verify network
access to GitHub from inside the container):

```bash
docker compose exec backend python -m app.services.mitre_sync
```
