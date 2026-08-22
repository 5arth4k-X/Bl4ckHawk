import uuid
from app.time_utils import utcnow

from sqlalchemy import Column, String, DateTime
from sqlalchemy.dialects.postgresql import UUID

from app.database import Base


class Report(Base):
    __tablename__ = "reports"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    report_name = Column(String(255), nullable=False)
    ioc = Column(String(512), nullable=False)
    generated_on = Column(DateTime, default=utcnow)
    pdf_path = Column(String(512), nullable=False)
