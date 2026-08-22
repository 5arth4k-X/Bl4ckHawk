from datetime import datetime
from typing import Optional, Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class IOCLookupRequest(BaseModel):
    value: str


class IOCResult(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: Optional[UUID] = None
    ioc_type: str
    ioc_value: str
    threat_score: float
    severity: str
    sources: dict[str, Any]
    tags: list[str] = []
    mitre_attack: Optional[dict[str, Any]] = None
    origin: str = "manual"
    status: str = "enriched"
    timestamp: Optional[datetime] = None
