from fastapi import APIRouter
from backend.app.services.dashboard_service import get_dashboard_stats, get_geo_data, get_mitre_heatmap

router = APIRouter()


@router.get("/stats")
async def dashboard_stats():
    """Get aggregated dashboard statistics."""
    return await get_dashboard_stats()


@router.get("/geo")
async def geo_threat_map():
    """Get geographic distribution of threat IPs."""
    return await get_geo_data()


@router.get("/mitre")
async def mitre_attack_heatmap():
    """Get MITRE ATT&CK technique heatmap data."""
    return await get_mitre_heatmap()


@router.get("/timeline")
async def threat_timeline():
    """Get threat activity timeline data."""
    from backend.app.services.dashboard_service import get_timeline_data
    return await get_timeline_data()


@router.get("/severity-distribution")
async def severity_distribution():
    """Get severity score distribution."""
    from backend.app.services.dashboard_service import get_severity_distribution
    return await get_severity_distribution()
