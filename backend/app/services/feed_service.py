"""Feed management service."""
from backend.app.config import get_settings
from backend.app.services.demo_data import get_demo_feeds, get_demo_recent_iocs

settings = get_settings()


async def get_active_feeds() -> list:
    """List active threat feeds."""
    if settings.demo_mode:
        return get_demo_feeds()
    return []


async def get_recent_feed_iocs(limit: int = 50) -> list:
    """Get most recently ingested IOCs from feeds."""
    if settings.demo_mode:
        return get_demo_recent_iocs(limit)
    return []
