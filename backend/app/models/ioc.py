import uuid
from app.time_utils import utcnow

from sqlalchemy import Column, String, Float, DateTime, JSON
from sqlalchemy.dialects.postgresql import UUID

from app.database import Base


class IOC(Base):
    __tablename__ = "iocs"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    ioc_type = Column(String(20), nullable=False, index=True)   # ip, domain, url, email, md5, sha1, sha256
    ioc_value = Column(String(512), nullable=False, index=True)
    source_summary = Column(JSON, nullable=True)                 # per-source raw + normalized results
    threat_score = Column(Float, nullable=True)
    severity = Column(String(20), nullable=True)                 # low, medium, high, critical
    tags = Column(JSON, nullable=True)                           # malware families, actor names, etc.
    origin = Column(String(20), nullable=False, default="manual", index=True)   # manual, feed_import, taxii
    status = Column(String(20), nullable=False, default="enriched", index=True)  # pending, enriched, failed, invalid
    timestamp = Column(DateTime, default=utcnow, index=True)
