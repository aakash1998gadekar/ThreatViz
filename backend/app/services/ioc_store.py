"""IOC Storage Service.

Handles persistence and retrieval of IOC data.
"""
import json
import csv
import io
from sqlalchemy import select, or_
from backend.app.database import async_session
from backend.app.models.ioc import IOC
from backend.app.models.schemas import IOCResponse


async def store_ioc(ioc_response: IOCResponse):
    """Store or update an IOC in the database."""
    async with async_session() as session:
        # Check if IOC already exists
        result = await session.execute(
            select(IOC).where(IOC.value == ioc_response.value)
        )
        existing = result.scalar_one_or_none()

        if existing:
            existing.severity_score = ioc_response.severity_score
            existing.confidence = ioc_response.confidence
            existing.tags = ioc_response.tags
            existing.mitre_techniques = ioc_response.mitre_techniques
            existing.raw_data = ioc_response.sources
            if ioc_response.geo_info:
                existing.geo_country = ioc_response.geo_info.get("country_code")
                existing.geo_lat = ioc_response.geo_info.get("latitude")
                existing.geo_lon = ioc_response.geo_info.get("longitude")
        else:
            new_ioc = IOC(
                value=ioc_response.value,
                ioc_type=ioc_response.ioc_type,
                severity_score=ioc_response.severity_score,
                confidence=ioc_response.confidence,
                source="enrichment",
                tags=ioc_response.tags,
                geo_country=ioc_response.geo_info.get("country_code") if ioc_response.geo_info else None,
                geo_lat=ioc_response.geo_info.get("latitude") if ioc_response.geo_info else None,
                geo_lon=ioc_response.geo_info.get("longitude") if ioc_response.geo_info else None,
                mitre_techniques=ioc_response.mitre_techniques,
                raw_data=ioc_response.sources,
            )
            session.add(new_ioc)

        await session.commit()


async def search_stored_iocs(query: str, ioc_type: str = None, min_severity: float = 0, limit: int = 50, offset: int = 0):
    """Search stored IOCs with filters."""
    async with async_session() as session:
        stmt = select(IOC).where(
            or_(
                IOC.value.contains(query),
                IOC.geo_country.contains(query),
            )
        )

        if ioc_type:
            stmt = stmt.where(IOC.ioc_type == ioc_type)
        if min_severity > 0:
            stmt = stmt.where(IOC.severity_score >= min_severity)

        stmt = stmt.order_by(IOC.severity_score.desc()).offset(offset).limit(limit)
        result = await session.execute(stmt)
        iocs = result.scalars().all()

        return [
            {
                "value": ioc.value,
                "ioc_type": ioc.ioc_type,
                "severity_score": ioc.severity_score,
                "confidence": ioc.confidence,
                "geo_country": ioc.geo_country,
                "tags": ioc.tags,
                "mitre_techniques": ioc.mitre_techniques,
                "last_seen": ioc.last_seen.isoformat() if ioc.last_seen else None,
            }
            for ioc in iocs
        ]


async def export_iocs_data(format: str, min_severity: float) -> tuple[str, str]:
    """Export IOCs in JSON or CSV format."""
    async with async_session() as session:
        stmt = select(IOC)
        if min_severity > 0:
            stmt = stmt.where(IOC.severity_score >= min_severity)
        stmt = stmt.order_by(IOC.severity_score.desc())

        result = await session.execute(stmt)
        iocs = result.scalars().all()

        data = [
            {
                "value": ioc.value,
                "type": ioc.ioc_type,
                "severity_score": ioc.severity_score,
                "confidence": ioc.confidence,
                "country": ioc.geo_country or "",
                "tags": ",".join(ioc.tags) if ioc.tags else "",
                "mitre_techniques": ",".join(ioc.mitre_techniques) if ioc.mitre_techniques else "",
                "first_seen": ioc.first_seen.isoformat() if ioc.first_seen else "",
                "last_seen": ioc.last_seen.isoformat() if ioc.last_seen else "",
            }
            for ioc in iocs
        ]

    if format == "csv":
        output = io.StringIO()
        if data:
            writer = csv.DictWriter(output, fieldnames=data[0].keys())
            writer.writeheader()
            writer.writerows(data)
        return output.getvalue(), "text/csv"
    else:
        return json.dumps(data, indent=2), "application/json"
