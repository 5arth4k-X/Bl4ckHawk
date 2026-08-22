import uuid
from app.time_utils import utcnow

from sqlalchemy import Column, String, DateTime, JSON, UniqueConstraint
from sqlalchemy.dialects.postgresql import UUID

from app.database import Base


class ThreatIntelCache(Base):
    """Caches raw responses per (ioc, source) so repeat lookups don't burn
    through rate-limited external API quotas."""

    __tablename__ = "threat_intel_cache"
    __table_args__ = (UniqueConstraint("ioc", "source", name="uq_ioc_source"),)

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    ioc = Column(String(512), nullable=False, index=True)
    source = Column(String(50), nullable=False)
    response = Column(JSON, nullable=True)
    last_updated = Column(DateTime, default=utcnow, onupdate=utcnow)
