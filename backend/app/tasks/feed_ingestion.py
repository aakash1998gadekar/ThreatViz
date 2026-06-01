"""Feed ingestion scheduler.

Periodically pulls fresh IOCs from configured threat intelligence feeds.
"""
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from loguru import logger
from backend.app.config import get_settings

settings = get_settings()
scheduler = AsyncIOScheduler()


async def ingest_otx_feeds():
    """Pull latest IOC pulses from AlienVault OTX."""
    if settings.demo_mode:
        logger.info("[Demo] Simulated OTX feed ingestion")
        return

    logger.info("Ingesting OTX feeds...")
    # Real implementation would pull from OTX API
    # and store results using ioc_store.store_ioc()


async def ingest_urlhaus_feeds():
    """Pull latest malicious URLs from URLhaus."""
    if settings.demo_mode:
        logger.info("[Demo] Simulated URLhaus feed ingestion")
        return

    logger.info("Ingesting URLhaus feeds...")


async def ingest_threatfox_feeds():
    """Pull latest IOCs from ThreatFox."""
    if settings.demo_mode:
        logger.info("[Demo] Simulated ThreatFox feed ingestion")
        return

    logger.info("Ingesting ThreatFox feeds...")


def start_scheduler():
    """Start the feed ingestion scheduler."""
    scheduler.add_job(ingest_otx_feeds, "interval", hours=1, id="otx_feed")
    scheduler.add_job(ingest_urlhaus_feeds, "interval", hours=1, id="urlhaus_feed")
    scheduler.add_job(ingest_threatfox_feeds, "interval", hours=2, id="threatfox_feed")
    scheduler.start()
    logger.info("Feed ingestion scheduler started")


def stop_scheduler():
    """Stop the feed ingestion scheduler."""
    scheduler.shutdown(wait=False)
    logger.info("Feed ingestion scheduler stopped")
