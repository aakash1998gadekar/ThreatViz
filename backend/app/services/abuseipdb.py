import httpx
from loguru import logger
from backend.app.config import get_settings
from backend.app.models.schemas import EnrichmentResult

settings = get_settings()

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


async def lookup_abuseipdb(ip: str) -> EnrichmentResult:
    """Query AbuseIPDB for IP reputation data."""
    if settings.demo_mode or not settings.abuseipdb_api_key:
        return _demo_abuseipdb_result(ip)

    headers = {
        "Key": settings.abuseipdb_api_key,
        "Accept": "application/json",
    }
    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90,
        "verbose": "",
    }

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.get(ABUSEIPDB_URL, headers=headers, params=params)

            if response.status_code == 200:
                data = response.json().get("data", {})
                return _parse_abuseipdb_response(data)
            else:
                logger.warning(f"AbuseIPDB API error: {response.status_code}")
                return _demo_abuseipdb_result(ip)

    except Exception as e:
        logger.error(f"AbuseIPDB lookup failed: {e}")
        return _demo_abuseipdb_result(ip)


def _parse_abuseipdb_response(data: dict) -> EnrichmentResult:
    """Parse AbuseIPDB response into normalized result."""
    abuse_confidence = data.get("abuseConfidenceScore", 0)
    total_reports = data.get("totalReports", 0)
    is_tor = data.get("isTor", False)
    country = data.get("countryCode", "")
    isp = data.get("isp", "")
    usage_type = data.get("usageType", "")

    score = abuse_confidence / 10  # Normalize to 0-10 scale
    confidence = min(1.0, total_reports / 50) if total_reports > 0 else 0.3

    tags = []
    if abuse_confidence > 75:
        tags.append("malicious")
    elif abuse_confidence > 40:
        tags.append("suspicious")
    else:
        tags.append("low_risk")

    if is_tor:
        tags.append("tor_exit_node")
    if "hosting" in usage_type.lower():
        tags.append("hosting")

    return EnrichmentResult(
        source="abuseipdb",
        score=round(score, 2),
        confidence=round(confidence, 2),
        details={
            "abuse_confidence_score": abuse_confidence,
            "total_reports": total_reports,
            "country_code": country,
            "isp": isp,
            "usage_type": usage_type,
            "is_tor": is_tor,
            "is_whitelisted": data.get("isWhitelisted", False),
        },
        tags=tags,
    )


def _demo_abuseipdb_result(ip: str) -> EnrichmentResult:
    """Return demo data for AbuseIPDB."""
    import hashlib
    seed = int(hashlib.md5(ip.encode()).hexdigest()[:8], 16)

    abuse_score = seed % 100
    total_reports = seed % 200
    countries = ["CN", "RU", "US", "BR", "IN", "DE", "NL", "KR", "UA", "VN"]
    isps = ["Digital Ocean", "AWS", "OVH", "Hetzner", "Alibaba Cloud", "China Telecom"]

    tags = []
    if abuse_score > 75:
        tags.extend(["malicious", "brute_force"])
    elif abuse_score > 40:
        tags.append("suspicious")
    else:
        tags.append("low_risk")

    if seed % 10 == 0:
        tags.append("tor_exit_node")

    return EnrichmentResult(
        source="abuseipdb",
        score=round(abuse_score / 10, 2),
        confidence=round(min(1.0, total_reports / 50), 2),
        details={
            "abuse_confidence_score": abuse_score,
            "total_reports": total_reports,
            "country_code": countries[seed % len(countries)],
            "isp": isps[seed % len(isps)],
            "usage_type": "Data Center/Web Hosting/Transit",
            "is_tor": seed % 10 == 0,
            "is_whitelisted": False,
        },
        tags=tags,
    )
