from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from slowapi.errors import RateLimitExceeded
from slowapi import _rate_limit_exceeded_handler
from slowapi.middleware import SlowAPIMiddleware

from app.config import settings
from app.database import init_db
from app.rate_limit import limiter
from app.routers import ioc, cve, dashboard, reports, feed, mitre


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    # Kick off an initial MITRE ATT&CK sync in the background if we've
    # never synced before, so a fresh install gets real technique data
    # right away instead of waiting for the weekly beat schedule.
    from app.services.mitre_sync import load_cache
    if load_cache() is None:
        try:
            from app.tasks import sync_mitre_attack_task
            sync_mitre_attack_task.delay()
        except Exception:
            pass  # Celery/Redis not reachable (e.g. running API standalone) — non-fatal
    yield
    # No teardown needed — SQLAlchemy connection pool and Celery client
    # clean up on process exit.


app = FastAPI(
    title="Bl4ckHawk",
    description="Centralized Cyber Threat Intelligence & IOC Analysis Platform",
    version="0.1.0",
    lifespan=lifespan,
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(SlowAPIMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(ioc.router)
app.include_router(cve.router)
app.include_router(dashboard.router)
app.include_router(reports.router)
app.include_router(feed.router)
app.include_router(mitre.router)


@app.get("/api/health")
def health_check():
    return {"status": "ok", "env": settings.APP_ENV}
