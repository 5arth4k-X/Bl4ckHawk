from datetime import datetime
from typing import Optional, Any

from pydantic import BaseModel


class CVEResult(BaseModel):
    cve_id: str
    cvss: Optional[float] = None
    severity: Optional[str] = None
    description: Optional[str] = None
    cwe: Optional[str] = None
    affected_products: list[Any] = []
    references: list[Any] = []
    in_cisa_kev: bool = False
    published_date: Optional[datetime] = None
