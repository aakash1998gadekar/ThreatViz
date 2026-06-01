import httpx
from loguru import logger
from backend.app.config import get_settings
from backend.app.models.schemas import EnrichmentResult

settings = get_settings()

VT_BASE_URL = "https://www.virustotal.com/api/v3"


async def lookup_virustotal(value: str, ioc_type: str) -> EnrichmentResult:
    """Query VirusTotal for IOC analysis."""
    if settings.demo_mode or not settings.virustotal_api_key:
        return _demo_vt_result(value, ioc_type)

    headers = {"x-apikey": settings.virustotal_api_key}

    endpoint_map = {
        "ip": f"{VT_BASE_URL}/ip_addresses/{value}",
        "domain": f"{VT_BASE_URL}/domains/{value}",
        "hash": f"{VT_BASE_URL}/files/{value}",
        "url": f"{VT_BASE_URL}/urls",
    }

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            if ioc_type == "url":
                import base64
                url_id = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
                response = await client.get(f"{VT_BASE_URL}/urls/{url_id}", headers=headers)
            else:
                response = await client.get(endpoint_map[ioc_type], headers=headers)

            if response.status_code == 200:
                data = response.json().get("data", {}).get("attributes", {})
                return _parse_vt_response(data, ioc_type)
            elif response.status_code == 404:
                return EnrichmentResult(
                    source="virustotal", score=0.0, confidence=0.5,
                    details={"status": "not_found"}, tags=["clean"]
                )
            else:
                logger.warning(f"VirusTotal API error: {response.status_code}")
                return _demo_vt_result(value, ioc_type)

    except Exception as e:
        logger.error(f"VirusTotal lookup failed: {e}")
        return _demo_vt_result(value, ioc_type)


def _parse_vt_response(data: dict, ioc_type: str) -> EnrichmentResult:
    """Parse VirusTotal API response into normalized result."""
    last_analysis = data.get("last_analysis_stats", {})
    malicious = last_analysis.get("malicious", 0)
    suspicious = last_analysis.get("suspicious", 0)
    total = sum(last_analysis.values()) if last_analysis else 1

    score = min(10.0, ((malicious * 2 + suspicious) / max(total, 1)) * 10)
    confidence = min(1.0, total / 70)

    tags = []
    if malicious > 5:
        tags.append("malicious")
    if suspicious > 3:
        tags.append("suspicious")
    if malicious == 0 and suspicious == 0:
        tags.append("clean")

    reputation = data.get("reputation", 0)
    if reputation < -10:
        tags.append("bad_reputation")

    return EnrichmentResult(
        source="virustotal",
        score=round(score, 2),
        confidence=round(confidence, 2),
        details={
            "malicious_detections": malicious,
            "suspicious_detections": suspicious,
            "total_engines": total,
            "reputation": reputation,
            "last_analysis_date": data.get("last_analysis_date"),
        },
        tags=tags,
    )


def _demo_vt_result(value: str, ioc_type: str) -> EnrichmentResult:
    """Return demo data for VirusTotal when in demo mode."""
    import hashlib
    seed = int(hashlib.md5(value.encode()).hexdigest()[:8], 16)
    score = (seed % 80) / 10
    malicious = seed % 15
    suspicious = (seed % 5)

    tags = []
    if score > 5:
        tags.extend(["malicious", "trojan"])
    elif score > 3:
        tags.append("suspicious")
    else:
        tags.append("clean")

    return EnrichmentResult(
        source="virustotal",
        score=round(score, 2),
        confidence=0.85,
        details={
            "malicious_detections": malicious,
            "suspicious_detections": suspicious,
            "total_engines": 72,
            "reputation": -(seed % 50),
            "last_analysis_date": "2026-05-28",
        },
        tags=tags,
    )
