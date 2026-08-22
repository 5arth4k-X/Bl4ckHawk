<div align="center">

```
 ____  _    _  _    ____ _  ___   _    ___        ___  __
| __ )| |  | || |  / ___| |/ / | | |  / \ \      / / |/ /
|  _ \| |  | || |_| |   | ' /| |_| | / _ \ \ /\ / /| ' /
| |_) | |__|__   _| |___| . \|  _  |/ ___ \ V  V / | . \
|____/|_____| |_|  \____|_|\_\_| |_/_/   \_\_/\_/  |_|\_\
```

### Centralized Cyber Threat Intelligence & IOC Analysis Platform

[![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-18-61DAFB?style=for-the-badge&logo=react&logoColor=black)](https://react.dev)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=for-the-badge&logo=docker&logoColor=white)](https://docs.docker.com/compose/)
[![License](https://img.shields.io/badge/License-MIT-brightgreen?style=for-the-badge)](LICENSE)
[![Status](https://img.shields.io/badge/Status-Active-red?style=for-the-badge)]()

_Point it at an IP, domain, URL, hash, or email — Bl4ckHawk fans out to eight threat-intel_
_sources at once, scores it, maps it to MITRE ATT&CK, and hands back one clean verdict._

</div>

---

## What is Bl4ckHawk?

Bl4ckHawk is a self-hosted **Cyber Threat Intelligence (CTI) and IOC analysis platform**.
Feed it an indicator — an IP, domain, URL, file hash, or email — and it queries eight
external threat-intel sources concurrently, blends the results into a single 0-100 threat
score, maps any identified malware family to MITRE ATT&CK techniques, and lets you
correlate it against everything else you've analyzed.

It's built for the "single analyst, own infrastructure" workflow: no login system, no
multi-tenant complexity — just point it at a domain or spin it up locally and start
triaging indicators.

```
+ IOC Analysis        — IP / domain / URL / email / MD5 / SHA1 / SHA256, 8 sources in parallel
+ Threat Scoring      — weighted 0-100 composite score with a documented, tunable methodology
+ CVE Lookup          — NVD data cross-referenced against the CISA Known Exploited Vulns catalog
+ Feed Import         — bulk CSV / JSON / STIX bundle upload with live pending → enriched status
+ TAXII 2.1/2.0 Client — discover servers, list collections, pull indicators directly into the app
+ MITRE ATT&CK Mapping — malware family → technique mapping, with a browsable technique library
+ Correlation Engine  — links indicators by shared malware tags AND shared hosting infrastructure
+ PDF Reporting       — generate, list, and download a report for any analyzed indicator
+ Dashboard           — at-a-glance stats across everything you've imported and analyzed
+ Response Caching    — per-(indicator, source) cache so repeat lookups don't burn API quotas
```

---

## Features

## IOC Analysis

Submit an IP, domain, URL, email address, or file hash (MD5/SHA1/SHA256) and Bl4ckHawk
classifies it, then fans out to all configured sources **concurrently** via
`asyncio.gather()` — so a lookup takes as long as the slowest single provider, not the sum
of all eight. Each source module degrades gracefully: a missing API key or a provider
outage is skipped, not treated as a crash, and is clearly distinguished in the UI from a
genuine "clean" result.

**Sources queried:** VirusTotal, AbuseIPDB, IPinfo, AlienVault OTX, Shodan, MalwareBazaar,
plus built-in Reverse DNS and WHOIS lookups (no API key needed for the last two).

## Threat Scoring

A documented, repeatable 0–100 score instead of an analyst's gut feeling:

| Signal                                            | Weight           |
| ------------------------------------------------- | ---------------- |
| VirusTotal detection ratio                        | 40%              |
| AbuseIPDB confidence score                        | 30%              |
| MalwareBazaar match (found/not found)             | 20%              |
| AlienVault OTX active pulses / Shodan known vulns | up to +10% boost |

If a source is unavailable (no key, or it errored), the remaining weights are
renormalized so a missing key never silently deflates the score. The severity band
(`low` / `medium` / `high` / `critical`) and which sources actually contributed
(`sources_used`) are both returned alongside the score.

## CVE Lookup

Look up any CVE ID and get CVSS score, severity, description, CWE, affected products, and
whether it's listed in **CISA's Known Exploited Vulnerabilities (KEV)** catalog — data
pulled from the NVD API and cached locally.

## Feed Import

Upload a CSV, JSON, or STIX 2.x bundle of indicators for bulk import. Every line is parsed
and given a database record immediately (`status: pending`), so the UI shows exactly what
was accepted and what was rejected (and why) without waiting on the background workers.
Celery then enriches each one and the page polls until every indicator flips to
`enriched` or `failed`.

## TAXII Client

Implements the TAXII 2.1 REST API directly (with an automatic fallback to the 2.0 media
type for older servers). From the Feed Import page you can:

1. **Discover** a TAXII server by its base URL (HTTP Basic auth if the server requires it).
2. **List collections** exposed by each of its API roots.
3. **Pull** STIX indicator objects from a collection — Bl4ckHawk parses the STIX pattern
   (e.g. `[ipv4-addr:value = '1.2.3.4']`) to extract the raw indicator and queues it for
   enrichment, exactly like a local file import.

> Currently supports HTTP Basic auth only — some servers require OAuth2 or an API-key
> header instead; that's the main open TAXII item (see [Known limitations](#known-limitations)).

## MITRE ATT&CK Mapping

Any malware family identified by MalwareBazaar or AlienVault OTX during enrichment is
mapped to its known MITRE ATT&CK techniques. The technique library itself is synced from
the canonical STIX 2.1 export on GitHub, cached locally, and refreshed weekly by a Celery
beat job (with an immediate sync on first startup so you're not waiting a week for real
data). A dedicated page lets you browse the full technique library independent of any
specific analysis.

## Correlation Engine

Compares a set of analyzed indicators along two independent dimensions:

- **Shared malware-family tags** (case-normalized, so `Emotet` and `emotet` match).
- **Shared hosting infrastructure** — ASN/org from IPinfo and registrant org from WHOIS.

A tag or org that links an unusually large share of the compared set is flagged as
_"common"_ (shown, not hidden — large multi-tenant infrastructure like Cloudflare will
naturally link many unrelated indicators) rather than presented as equally meaningful to
every other match. The correlation graph draws malware-family edges and infrastructure
edges in distinct colors.

## PDF Reporting

Generate a PDF report for any analyzed indicator — full source breakdown, threat score,
and MITRE mapping — then browse and re-download every report you've generated from the
Reports page.

## Dashboard & Caching

The dashboard gives an at-a-glance view of everything analyzed and imported. Under the
hood, every (indicator, source) pair is cached in Postgres so re-analyzing the same
indicator doesn't re-burn rate-limited external API quota.

---

## Architecture

```
Browser (React, :5173 dev / :80 prod via nginx)
        │  axios
        ▼
FastAPI (:8000)
        │
        ├─ synchronous path: /api/ioc/analyze, /api/cve/{id}, /api/dashboard/stats
        │     → asyncio.gather() fans out to all 8 source integrations concurrently
        │     → SQLAlchemy → PostgreSQL
        │
        └─ async path: /api/feed/import, /api/feed/taxii/pull
              → Celery task queued via Redis broker
              → celery_worker enriches each indicator in the background
              → celery_beat refreshes CISA KEV (6h) and MITRE ATT&CK (weekly)
```

| Layer            | Tech                                                                  |
| ---------------- | --------------------------------------------------------------------- |
| Frontend         | React 18 + Vite, Tailwind CSS, Chart.js, D3 (correlation graph)       |
| Backend API      | FastAPI, SQLAlchemy 2.0, Pydantic v2, slowapi (rate limiting)         |
| Background jobs  | Celery + Redis (broker & result backend)                              |
| Database         | PostgreSQL 16, schema managed by Alembic migrations                   |
| Reporting        | ReportLab (PDF generation)                                            |
| Containerization | Docker + Docker Compose (dev & prod configs), nginx for prod frontend |

More detail in [`docs/architecture.md`](docs/architecture.md) and
[`docs/testing_and_api.md`](docs/testing_and_api.md).

---

## Installation

Bl4ckHawk needs five moving parts: the FastAPI backend, a Celery worker, Celery beat,
PostgreSQL, and Redis, plus the React frontend. **Docker Compose is the easiest way to run
all of them together** — the native setup below is for when you don't want Docker.

### Option A — Docker (recommended, Linux or Windows)

<details open>
<summary><b>Linux</b></summary>

```bash
# 1. Install Docker Engine + Docker Compose plugin (skip if already installed)
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker $USER   # log out/in afterwards so this takes effect

# 2. Clone the repo
git clone https://github.com/<your-username>/Bl4ckHawk.git
cd Bl4ckHawk

# 3. Configure environment
cp .env.example .env
nano .env   # add your API keys — see "API Keys" below. All are optional.

# 4. Build and start everything
docker compose up --build -d

# 5. Check it's up
docker compose ps
```

- Frontend: **http://localhost:5173**
- Backend API docs (Swagger): **http://localhost:8000/docs**

</details>

<details>
<summary><b>Windows</b></summary>

```powershell
# 1. Install Docker Desktop for Windows (enable WSL2 backend during setup)
#    https://www.docker.com/products/docker-desktop/

# 2. Clone the repo (PowerShell, Git Bash, or WSL terminal)
git clone https://github.com/<your-username>/Bl4ckHawk.git
cd Bl4ckHawk

# 3. Configure environment
copy .env.example .env
notepad .env   # add your API keys — see "API Keys" below. All are optional.

# 4. Build and start everything
docker compose up --build -d

# 5. Check it's up
docker compose ps
```

- Frontend: **http://localhost:5173**
- Backend API docs (Swagger): **http://localhost:8000/docs**

> [!TIP]
> Run these from **PowerShell, Git Bash, or a WSL2 terminal** — Command Prompt (`cmd.exe`)
> works too, just swap `copy` for the same command (it's identical on Windows).

</details>

**Stopping / resetting:**

```bash
docker compose down          # stop everything, keep data
docker compose down -v       # stop everything AND wipe the database volume
```

**Production deployment** (nginx-served static frontend, no dev servers, nothing but port
80 exposed):

```bash
cp .env.example .env   # fill in real secrets + a real SECRET_KEY
docker compose -f docker-compose.prod.yml up --build -d
```

---

### Option B — Without Docker (native install)

<details>
<summary><b>Linux (Debian/Ubuntu-based)</b></summary>

**Prerequisites:** Python 3.12+, Node.js 20+, PostgreSQL 16, Redis 7.

```bash
# 1. Install system dependencies
sudo apt update
sudo apt install -y python3.12 python3.12-venv postgresql redis-server nodejs npm

# 2. Start Postgres & Redis
sudo systemctl start postgresql redis-server
sudo systemctl enable postgresql redis-server

# 3. Create the database
sudo -u postgres psql -c "CREATE USER bl4ckhawk WITH PASSWORD 'change-me';"
sudo -u postgres psql -c "CREATE DATABASE bl4ckhawk OWNER bl4ckhawk;"

# 4. Clone the repo
git clone https://github.com/<your-username>/Bl4ckHawk.git
cd Bl4ckHawk
cp .env.example .env
nano .env   # set DATABASE_URL/REDIS_URL to localhost (see note below), add API keys

# 5. Backend — Python virtual environment
cd backend
python3.12 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# 6. Run database migrations
alembic upgrade head

# 7. Start the API server (in this terminal)
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload

# 8. In a NEW terminal — Celery worker (repeat step 5's venv activation first)
cd Bl4ckHawk/backend && source venv/bin/activate
celery -A app.celery_app worker --loglevel=info

# 9. In a THIRD terminal — Celery beat (scheduled MITRE/KEV syncs)
cd Bl4ckHawk/backend && source venv/bin/activate
celery -A app.celery_app beat --loglevel=info

# 10. In a FOURTH terminal — frontend
cd Bl4ckHawk/frontend
npm install
npm run dev
```

> [!IMPORTANT]
> The default `.env.example` points `DATABASE_URL`, `REDIS_URL`, `CELERY_BROKER_URL`, and
> `CELERY_RESULT_BACKEND` at Docker service names (`db`, `redis`). Running natively,
> replace those hostnames with `localhost`, e.g.
> `DATABASE_URL=postgresql+psycopg2://bl4ckhawk:change-me@localhost:5432/bl4ckhawk` and
> `REDIS_URL=redis://localhost:6379/0`.

- Frontend: **http://localhost:5173**
- Backend API docs: **http://localhost:8000/docs**

</details>

<details>
<summary><b>Windows (native, no Docker)</b></summary>

Redis doesn't officially support native Windows, so the practical path is to run
**Postgres, Python, and Node natively**, and get **Redis via WSL2** (or a Windows Redis
port such as Memurai). WSL2 is the path below.

```powershell
# 1. Install prerequisites
#    - Python 3.12: https://www.python.org/downloads/  (check "Add to PATH" in the installer)
#    - Node.js 20 LTS: https://nodejs.org/
#    - PostgreSQL 16: https://www.postgresql.org/download/windows/
#    - WSL2 + a Linux distro (for Redis): wsl --install   (then reboot)

# 2. Inside your WSL2 terminal — install and start Redis
sudo apt update && sudo apt install -y redis-server
sudo service redis-server start
# Redis is now reachable from Windows at localhost:6379

# 3. Back in PowerShell — create the Postgres database
#    (use pgAdmin, or psql from the PostgreSQL install):
psql -U postgres -c "CREATE USER bl4ckhawk WITH PASSWORD 'change-me';"
psql -U postgres -c "CREATE DATABASE bl4ckhawk OWNER bl4ckhawk;"

# 4. Clone the repo
git clone https://github.com/<your-username>/Bl4ckHawk.git
cd Bl4ckHawk
copy .env.example .env
notepad .env
#   set DATABASE_URL/REDIS_URL host to localhost, e.g.
#   DATABASE_URL=postgresql+psycopg2://bl4ckhawk:change-me@localhost:5432/bl4ckhawk
#   REDIS_URL=redis://localhost:6379/0

# 5. Backend — virtual environment
cd backend
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt

# 6. Run migrations
alembic upgrade head

# 7. Start the API (this terminal)
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload

# 8. New terminal — Celery worker
cd Bl4ckHawk\backend
venv\Scripts\activate
celery -A app.celery_app worker --loglevel=info --pool=solo

# 9. New terminal — Celery beat
cd Bl4ckHawk\backend
venv\Scripts\activate
celery -A app.celery_app beat --loglevel=info

# 10. New terminal — frontend
cd Bl4ckHawk\frontend
npm install
npm run dev
```

> [!NOTE]
> Celery's default worker pool (`prefork`) needs `--pool=solo` (or `--pool=threads`) on
> native Windows — `prefork` relies on Unix `fork()`, which Windows doesn't have.

- Frontend: **http://localhost:5173**
- Backend API docs: **http://localhost:8000/docs**

</details>

---

## API Keys

Every external source is optional — leave a key blank in `.env` and Bl4ckHawk simply
skips that source rather than failing the whole analysis. More keys = more complete
enrichment.

| Variable                 | Source                   | Get a key                                                                                                                                                |
| ------------------------ | ------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `VIRUSTOTAL_API_KEY`     | VirusTotal               | [virustotal.com/gui/join-us](https://www.virustotal.com/gui/join-us) (free tier)                                                                         |
| `ABUSEIPDB_API_KEY`      | AbuseIPDB                | [abuseipdb.com/register](https://www.abuseipdb.com/register)                                                                                             |
| `ALIENVAULT_OTX_API_KEY` | AlienVault OTX           | [otx.alienvault.com](https://otx.alienvault.com/) — sign up, key is in your profile                                                                      |
| `SHODAN_API_KEY`         | Shodan                   | [account.shodan.io/register](https://account.shodan.io/register)                                                                                         |
| `MALWAREBAZAAR_API_KEY`  | MalwareBazaar (abuse.ch) | [bazaar.abuse.ch/account](https://bazaar.abuse.ch/account/) — abuse.ch requires an Auth-Key for all API calls                                            |
| `IPINFO_API_KEY`         | IPinfo                   | [ipinfo.io/signup](https://ipinfo.io/signup) (free tier)                                                                                                 |
| `NVD_API_KEY`            | NVD (CVE lookups)        | [nvd.nist.gov/developers/request-an-api-key](https://nvd.nist.gov/developers/request-an-api-key) — works without a key too, just rate-limited much lower |

Reverse DNS and WHOIS need no key — they're built in.

---

## Testing

```bash
cd backend
source venv/bin/activate   # if running natively; skip inside the Docker container
pytest
```

63 tests across source-error handling, correlation logic, feed-import visibility, MITRE
mapping, scoring, STIX parsing, and input validation — see
[`docs/testing_and_api.md`](docs/testing_and_api.md) for how the suite is organized.

---

## Project structure

```
Bl4ckHawk/
├── backend/
│   ├── app/
│   │   ├── routers/        ← FastAPI endpoints (ioc, cve, dashboard, feed, mitre, reports)
│   │   ├── services/       ← one module per external source + scoring/correlation engines
│   │   ├── models/         ← SQLAlchemy models (iocs, cves, reports, threat_intel_cache)
│   │   ├── schemas/        ← Pydantic request/response models
│   │   └── tasks.py        ← Celery background tasks
│   ├── migrations/         ← Alembic schema migrations
│   └── tests/               ← pytest suite (63 tests)
├── frontend/
│   └── src/
│       ├── pages/           ← Dashboard, IOC Search, Feed Import, Correlation, MITRE, Reports, CVE
│       └── components/      ← ThreatScoreCard, SourceResultAccordion, CorrelationGraph, etc.
├── docker/                  ← nginx config for production frontend
├── docs/                    ← architecture.md, testing_and_api.md
├── docker-compose.yml       ← dev stack
└── docker-compose.prod.yml  ← production stack (nginx + no dev servers)
```

---

## Known limitations

- **TAXII auth** — the client supports HTTP Basic auth only; some servers (e.g. CISA AIS)
  require OAuth2 or an API-key header instead.
- **Single-analyst by design** — no login/auth system, matching the original project scope.
  Would need auth reintroduced for a shared/multi-analyst deployment.
- **Country heatmap** — the dashboard's "top countries" panel is a ranked bar chart (real
  IPinfo geolocation data), not a rendered world map.

---

## Disclaimer

> [!CAUTION]
> Bl4ckHawk is intended for **authorized security research, threat intelligence, and
> educational purposes only**. Several integrated sources (VirusTotal, AbuseIPDB, Shodan,
> etc.) have their own usage policies and rate limits — you are responsible for complying
> with each provider's terms of service. The authors are not responsible for any misuse of
> this tool or of the third-party services it integrates with.

---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

<div align="center">
 
Made for the security community

[![GitHub](https://img.shields.io/badge/GitHub-5arth4k--X-red?style=for-the-badge&logo=github)](https://github.com/5arth4k-X)

</div>
