from sqlalchemy import Column, String, Float, DateTime, Integer, JSON, Text
from sqlalchemy.sql import func
from backend.app.database import Base


class IOC(Base):
    __tablename__ = "iocs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    value = Column(String(512), nullable=False, index=True)
    ioc_type = Column(String(50), nullable=False, index=True)  # ip, domain, url, hash
    severity_score = Column(Float, default=0.0)
    confidence = Column(Float, default=0.0)
    source = Column(String(100), nullable=True)
    tags = Column(JSON, default=list)
    geo_country = Column(String(100), nullable=True)
    geo_lat = Column(Float, nullable=True)
    geo_lon = Column(Float, nullable=True)
    mitre_techniques = Column(JSON, default=list)
    raw_data = Column(JSON, default=dict)
    first_seen = Column(DateTime(timezone=True), server_default=func.now())
    last_seen = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class ThreatFeed(Base):
    __tablename__ = "threat_feeds"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(200), nullable=False)
    source = Column(String(100), nullable=False)
    description = Column(Text, nullable=True)
    ioc_count = Column(Integer, default=0)
    last_updated = Column(DateTime(timezone=True), server_default=func.now())
    created_at = Column(DateTime(timezone=True), server_default=func.now())
