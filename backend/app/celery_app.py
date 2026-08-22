from celery import Celery
from celery.schedules import crontab

from app.config import settings

celery_app = Celery(
    "bl4ckhawk",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
    include=["app.tasks"],
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    # If the broker/result backend is genuinely unreachable (e.g. the API
    # container started before Redis, or Redis is down), fail within a few
    # seconds rather than retrying for tens of seconds — callers like
    # app/routers/feed.py._queue_for_enrichment() and the startup MITRE
    # sync hook in main.py both need a fast, clear failure to degrade
    # gracefully instead of blocking a request.
    broker_connection_retry_on_startup=False,
    broker_connection_timeout=3,
    broker_transport_options={"socket_timeout": 3, "socket_connect_timeout": 3, "max_retries": 1},
    result_backend_transport_options={"socket_timeout": 3, "socket_connect_timeout": 3, "retry_policy": {"max_retries": 1}},
)

# Refresh the CISA KEV catalog cache every 6 hours (Module 3's "recently
# exploited" flag stays fresh without hitting CISA on every CVE lookup).
celery_app.conf.beat_schedule = {
    "refresh-cisa-kev": {
        "task": "app.tasks.refresh_kev_task",
        "schedule": crontab(minute=0, hour="*/6"),
    },
    "sync-mitre-attack": {
        "task": "app.tasks.sync_mitre_attack_task",
        # Weekly — MITRE ATT&CK is versioned/updated a few times a year,
        # no need to hammer GitHub daily.
        "schedule": crontab(minute=0, hour=3, day_of_week=1),
    },
}
