import uuid
from app.time_utils import utcnow

from sqlalchemy import Column, String, Float, DateTime, Text, Boolean, JSON
from sqlalchemy.dialects.postgresql import UUID

from app.database import Base


class CVE(Base):
    __tablename__ = "cves"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    cve_id = Column(String(30), unique=True, index=True, nullable=False)
    cvss = Column(Float, nullable=True)
    severity = Column(String(20), nullable=True)
    description = Column(Text, nullable=True)
    cwe = Column(String(50), nullable=True)
    affected_products = Column(JSON, nullable=True)
    references = Column(JSON, nullable=True)
    in_cisa_kev = Column(Boolean, default=False)
    published_date = Column(DateTime, nullable=True)
    cached_at = Column(DateTime, default=utcnow)
