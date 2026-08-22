from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base

from app.config import settings

engine = create_engine(settings.DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()


def get_db():
    """FastAPI dependency that yields a DB session and always closes it."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    """Dev-convenience fallback: create any tables Alembic hasn't created
    yet. Production/Docker startup runs `alembic upgrade head` (see
    Dockerfile CMD) as the real source of schema truth — this is a no-op
    safety net for anyone running `uvicorn` directly without migrating
    first, not a replacement for migrations."""
    from app.models import ioc, cve, report, cache  # noqa: F401  (register models)
    Base.metadata.create_all(bind=engine)
