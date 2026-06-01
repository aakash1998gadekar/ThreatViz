from fastapi import APIRouter
from backend.app.services.feed_service import get_active_feeds, get_recent_feed_iocs

router = APIRouter()


@router.get("/active")
async def list_active_feeds():
    """List all active threat intelligence feeds."""
    return await get_active_feeds()


@router.get("/recent")
async def recent_feed_entries(limit: int = 50):
    """Get the most recently ingested IOCs from feeds."""
    return await get_recent_feed_iocs(limit)
