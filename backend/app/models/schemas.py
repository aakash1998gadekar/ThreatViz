from pydantic import BaseModel, Field
from typing import Optional
from datetime import datetime


class IOCRequest(BaseModel):
    value: str = Field(..., description="IOC value (IP, domain, URL, or hash)")
    ioc_type: Optional[str] = Field(None, description="Type hint: ip, domain, url, hash. Auto-detected if omitted.")


class IOCResponse(BaseModel):
    value: str
    ioc_type: str
    severity_score: float
    confidence: float
    sources: dict
    tags: list[str]
    geo_info: Optional[dict] = None
    mitre_techniques: list[str]
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None


class EnrichmentResult(BaseModel):
    source: str
    score: float
    confidence: float
    details: dict
    tags: list[str]
    mitre_techniques: list[str] = []


class DashboardStats(BaseModel):
    total_iocs: int
    critical_iocs: int
    high_iocs: int
    medium_iocs: int
    low_iocs: int
    top_countries: list[dict]
    severity_distribution: list[dict]
    recent_iocs: list[dict]
    mitre_heatmap: list[dict]
    timeline_data: list[dict]
