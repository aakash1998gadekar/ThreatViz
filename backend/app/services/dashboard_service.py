"""Dashboard aggregation service.

Provides pre-computed statistics for the frontend dashboard.
"""
from sqlalchemy import select, func
from backend.app.database import async_session
from backend.app.models.ioc import IOC
from backend.app.config import get_settings
from backend.app.services.demo_data import get_demo_dashboard_stats, get_demo_geo_data, get_demo_mitre_heatmap, get_demo_timeline, get_demo_severity_distribution

settings = get_settings()


async def get_dashboard_stats() -> dict:
    """Get aggregated statistics for dashboard overview."""
    if settings.demo_mode:
        return get_demo_dashboard_stats()

    async with async_session() as session:
        total = await session.scalar(select(func.count(IOC.id)))
        critical = await session.scalar(select(func.count(IOC.id)).where(IOC.severity_score >= 8.0))
        high = await session.scalar(select(func.count(IOC.id)).where(IOC.severity_score.between(6.0, 7.99)))
        medium = await session.scalar(select(func.count(IOC.id)).where(IOC.severity_score.between(4.0, 5.99)))
        low = await session.scalar(select(func.count(IOC.id)).where(IOC.severity_score < 4.0))

        # Recent IOCs
        recent = await session.execute(
            select(IOC).order_by(IOC.created_at.desc()).limit(10)
        )
        recent_iocs = [
            {"value": i.value, "type": i.ioc_type, "severity": i.severity_score, "country": i.geo_country}
            for i in recent.scalars().all()
        ]

        return {
            "total_iocs": total or 0,
            "critical_iocs": critical or 0,
            "high_iocs": high or 0,
            "medium_iocs": medium or 0,
            "low_iocs": low or 0,
            "recent_iocs": recent_iocs,
        }


async def get_geo_data() -> list:
    """Get geographic distribution for threat map."""
    if settings.demo_mode:
        return get_demo_geo_data()

    async with async_session() as session:
        result = await session.execute(
            select(IOC.value, IOC.geo_lat, IOC.geo_lon, IOC.geo_country, IOC.severity_score)
            .where(IOC.geo_lat.isnot(None))
            .order_by(IOC.severity_score.desc())
            .limit(200)
        )
        return [
            {"value": r[0], "lat": r[1], "lon": r[2], "country": r[3], "severity": r[4]}
            for r in result.all()
        ]


async def get_mitre_heatmap() -> list:
    """Get MITRE ATT&CK technique frequency data."""
    if settings.demo_mode:
        return get_demo_mitre_heatmap()

    async with async_session() as session:
        result = await session.execute(select(IOC.mitre_techniques).where(IOC.mitre_techniques.isnot(None)))
        technique_count = {}
        for row in result.scalars().all():
            if row:
                for tech in row:
                    technique_count[tech] = technique_count.get(tech, 0) + 1

        return [{"technique": k, "count": v} for k, v in sorted(technique_count.items(), key=lambda x: x[1], reverse=True)]


async def get_timeline_data() -> list:
    """Get threat activity timeline."""
    if settings.demo_mode:
        return get_demo_timeline()

    async with async_session() as session:
        result = await session.execute(
            select(
                func.date(IOC.created_at).label("date"),
                func.count(IOC.id).label("count"),
                func.avg(IOC.severity_score).label("avg_severity"),
            )
            .group_by(func.date(IOC.created_at))
            .order_by(func.date(IOC.created_at).desc())
            .limit(30)
        )
        return [{"date": str(r[0]), "count": r[1], "avg_severity": round(r[2], 2)} for r in result.all()]


async def get_severity_distribution() -> list:
    """Get severity score distribution."""
    if settings.demo_mode:
        return get_demo_severity_distribution()

    async with async_session() as session:
        result = await session.execute(
            select(IOC.severity_score).order_by(IOC.severity_score)
        )
        scores = [r[0] for r in result.all()]
        bins = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for s in scores:
            if s >= 8:
                bins["critical"] += 1
            elif s >= 6:
                bins["high"] += 1
            elif s >= 4:
                bins["medium"] += 1
            elif s >= 2:
                bins["low"] += 1
            else:
                bins["info"] += 1
        return [{"severity": k, "count": v} for k, v in bins.items()]
