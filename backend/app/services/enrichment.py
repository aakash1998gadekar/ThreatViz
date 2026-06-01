"""IOC Enrichment Orchestrator.

Coordinates lookups across multiple threat intelligence sources
and aggregates results into a unified IOC assessment.
"""
import asyncio
from loguru import logger
from backend.app.models.schemas import IOCResponse
from backend.app.services.virustotal import lookup_virustotal
from backend.app.services.abuseipdb import lookup_abuseipdb
from backend.app.services.otx import lookup_otx
from backend.app.services.scoring import calculate_combined_score
from backend.app.services.ioc_store import store_ioc


async def enrich_ioc(value: str, ioc_type: str) -> IOCResponse:
    """
    Enrich an IOC by querying all available threat intelligence sources in parallel.
    Aggregates results and stores in database.
    """
    # Run all lookups concurrently
    tasks = [lookup_virustotal(value, ioc_type), lookup_otx(value, ioc_type)]

    # AbuseIPDB only supports IP lookups
    if ioc_type == "ip":
        tasks.append(lookup_abuseipdb(value))

    results = await asyncio.gather(*tasks, return_exceptions=True)

    # Filter out failed lookups
    enrichment_results = []
    for r in results:
        if isinstance(r, Exception):
            logger.warning(f"Enrichment source failed: {r}")
        else:
            enrichment_results.append(r)

    if not enrichment_results:
        raise Exception("All enrichment sources failed")

    # Calculate combined score
    severity_score, confidence = calculate_combined_score(enrichment_results)

    # Aggregate tags and MITRE techniques
    all_tags = set()
    all_mitre = set()
    sources_detail = {}
    geo_info = None

    for result in enrichment_results:
        all_tags.update(result.tags)
        all_mitre.update(result.mitre_techniques)
        sources_detail[result.source] = {
            "score": result.score,
            "confidence": result.confidence,
            "details": result.details,
        }
        # Extract geo info from AbuseIPDB
        if result.source == "abuseipdb" and result.details.get("country_code"):
            geo_info = _get_geo_info(value, result.details.get("country_code"))

    # If no geo info from AbuseIPDB, generate from demo
    if geo_info is None and ioc_type == "ip":
        geo_info = _get_geo_info(value, "US")

    response = IOCResponse(
        value=value,
        ioc_type=ioc_type,
        severity_score=severity_score,
        confidence=confidence,
        sources=sources_detail,
        tags=list(all_tags),
        geo_info=geo_info,
        mitre_techniques=list(all_mitre),
    )

    # Store in database (fire-and-forget)
    asyncio.create_task(store_ioc(response))

    return response


def _get_geo_info(ip: str, country_code: str) -> dict:
    """Generate geo information for IP-based IOCs."""
    import hashlib
    seed = int(hashlib.md5(ip.encode()).hexdigest()[:8], 16)

    # Approximate coordinates per country
    country_coords = {
        "CN": (35.86, 104.19), "RU": (61.52, 105.31), "US": (37.09, -95.71),
        "BR": (-14.23, -51.92), "IN": (20.59, 78.96), "DE": (51.16, 10.45),
        "NL": (52.13, 5.29), "KR": (35.91, 127.77), "UA": (48.38, 31.16),
        "VN": (14.06, 108.28), "IR": (32.43, 53.69), "NG": (9.08, 8.68),
    }

    lat, lon = country_coords.get(country_code, (0, 0))
    # Add some randomness within the country
    lat += (seed % 10 - 5) * 0.5
    lon += (seed % 10 - 5) * 0.5

    return {
        "country_code": country_code,
        "latitude": round(lat, 4),
        "longitude": round(lon, 4),
    }
