# Architecture

## Request flow

```
Browser (React, :5173 dev / :80 prod via nginx)
        │  axios, same-origin in prod / VITE_API_BASE_URL in dev
        ▼
FastAPI (:8000)
        │
        ├─ synchronous path: /api/ioc/analyze, /api/cve/{id}, /api/dashboard/stats
        │     → asyncio.gather() fans out to 6 source integrations concurrently
        │     → SQLAlchemy session → PostgreSQL
        │
        └─ async path: /api/feed/import, /api/feed/taxii/pull
              → Celery task queued via Redis broker
              → celery_worker enriches each indicator in the background
              → celery_beat refreshes CISA KEV (6h) and MITRE ATT&CK (weekly)
```

## Why concurrent fan-out instead of sequential calls

`services/enrichment.py` uses `asyncio.gather()` across all 6 source
integrations. Each integration module (`virustotal.py`, `abuseipdb.py`,
etc.) already handles its own missing-key/failure case by returning `None`
rather than raising — so the orchestrator never needs a try/except per
source, and one slow or down provider doesn't block the others. Total
latency for `/api/ioc/analyze` is roughly the slowest single provider, not
the sum of all six.

## Why background jobs for feed imports

A CSV/STIX feed can contain thousands of indicators. Enriching all of them
synchronously inside the HTTP request would either time out or force the
client to hold a connection open for minutes. `/api/feed/import` and
`/api/feed/taxii/pull` instead parse the input, queue one Celery task per
indicator via `bulk_import_task`, and return immediately with a count.

## Why a local MITRE ATT&CK cache instead of live API calls per request

There's no live query API for MITRE ATT&CK — the canonical source is a
versioned STIX 2.1 JSON export on GitHub
(`mitre-attack/attack-stix-data`), several MB in size. Fetching and
re-parsing that per-request would be wasteful and slow. Instead,
`mitre_sync.py` fetches it once, extracts just the technique library and
malware-family → technique relationships into a small JSON file, and
`mitre_attack.py` reads that file. A Celery beat job refreshes it weekly;
an app-startup hook also triggers a sync immediately if the cache has
never been built, so a fresh install doesn't wait a week for real data.

## Data model

See `backend/app/models/` — four tables: `iocs`, `cves`, `reports`,
`threat_intel_cache`. Schema is managed by Alembic
(`backend/migrations/`), not by SQLAlchemy's `create_all` — see
`docker/` entrypoint for how migrations run on container startup.

## Security posture

- No authentication/authorization by design — this is a single-analyst
  local tool, not a multi-tenant service (see the original spec's "no
  login, no user management" requirement).
- Rate limiting via `slowapi`, keyed by client IP (`app/rate_limit.py`),
  with a stricter limit on `/api/ioc/analyze` since it fans out to 6
  external APIs that themselves rate-limit Bl4ckHawk.
- All external API keys are read from environment variables
  (`app/config.py`) and are never returned in any API response or logged.
- Input validation happens before any external call: `services/validators.py`
  rejects anything that isn't a well-formed IOC before it reaches a
  network call.
