import httpx
from loguru import logger
from backend.app.config import get_settings
from backend.app.models.schemas import EnrichmentResult

settings = get_settings()

OTX_BASE_URL = "https://otx.alienvault.com/api/v1"


async def lookup_otx(value: str, ioc_type: str) -> EnrichmentResult:
    """Query AlienVault OTX for threat intelligence."""
    if settings.demo_mode or not settings.otx_api_key:
        return _demo_otx_result(value, ioc_type)

    headers = {"X-OTX-API-KEY": settings.otx_api_key}

    section_map = {
        "ip": f"{OTX_BASE_URL}/indicators/IPv4/{value}/general",
        "domain": f"{OTX_BASE_URL}/indicators/domain/{value}/general",
        "hash": f"{OTX_BASE_URL}/indicators/file/{value}/general",
        "url": f"{OTX_BASE_URL}/indicators/url/{value}/general",
    }

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.get(section_map[ioc_type], headers=headers)

            if response.status_code == 200:
                data = response.json()
                return _parse_otx_response(data, ioc_type)
            else:
                logger.warning(f"OTX API error: {response.status_code}")
                return _demo_otx_result(value, ioc_type)

    except Exception as e:
        logger.error(f"OTX lookup failed: {e}")
        return _demo_otx_result(value, ioc_type)


def _parse_otx_response(data: dict, ioc_type: str) -> EnrichmentResult:
    """Parse OTX response into normalized result."""
    pulse_count = data.get("pulse_info", {}).get("count", 0)
    pulses = data.get("pulse_info", {}).get("pulses", [])

    # Extract MITRE ATT&CK techniques from pulses
    mitre_techniques = set()
    tags = set()
    for pulse in pulses[:10]:
        for tag in pulse.get("tags", []):
            tags.add(tag.lower())
        attack_ids = pulse.get("attack_ids", [])
        for attack in attack_ids:
            if attack.get("id"):
                mitre_techniques.add(attack["id"])

    score = min(10.0, pulse_count * 1.5)
    confidence = min(1.0, pulse_count / 20)

    tag_list = list(tags)[:10]
    if pulse_count > 5:
        tag_list.append("high_exposure")
    if pulse_count == 0:
        tag_list.append("no_intel")

    return EnrichmentResult(
        source="otx",
        score=round(score, 2),
        confidence=round(confidence, 2),
        details={
            "pulse_count": pulse_count,
            "related_pulses": [p.get("name", "") for p in pulses[:5]],
            "adversary": data.get("pulse_info", {}).get("related", {}).get("adversary", []),
        },
        tags=tag_list,
        mitre_techniques=list(mitre_techniques),
    )


def _demo_otx_result(value: str, ioc_type: str) -> EnrichmentResult:
    """Return demo OTX data."""
    import hashlib
    seed = int(hashlib.md5(value.encode()).hexdigest()[:8], 16)

    pulse_count = seed % 12
    mitre_techniques_pool = [
        "T1059", "T1053", "T1071", "T1105", "T1027", "T1082", "T1055",
        "T1566", "T1486", "T1021", "T1036", "T1070", "T1547", "T1003",
        "T1190", "T1133", "T1078", "T1562", "T1048", "T1041",
    ]
    pulse_names = [
        "APT29 Campaign 2026", "Emotet Resurgence", "LockBit 4.0 IOCs",
        "Cobalt Strike Beacons", "QakBot Distribution", "Phishing Kit Infrastructure",
        "Raspberry Robin Worm", "AsyncRAT C2 Servers", "RedLine Stealer",
        "SolarMarker Backdoor", "IcedID Banking Trojan",
    ]

    selected_techniques = [mitre_techniques_pool[(seed + i) % len(mitre_techniques_pool)] for i in range(seed % 5)]
    selected_pulses = [pulse_names[(seed + i) % len(pulse_names)] for i in range(min(pulse_count, 5))]

    tags = ["threat_intel"]
    if pulse_count > 5:
        tags.extend(["high_exposure", "apt"])
    elif pulse_count > 2:
        tags.append("suspicious")
    else:
        tags.append("low_exposure")

    return EnrichmentResult(
        source="otx",
        score=round(min(10.0, pulse_count * 1.5), 2),
        confidence=round(min(1.0, pulse_count / 20), 2),
        details={
            "pulse_count": pulse_count,
            "related_pulses": selected_pulses,
            "adversary": ["APT29", "FIN7"][seed % 2: seed % 2 + 1] if pulse_count > 5 else [],
        },
        tags=tags,
        mitre_techniques=selected_techniques,
    )
