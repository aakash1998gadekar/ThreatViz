"""Combined severity scoring algorithm.

Aggregates scores from multiple threat intelligence sources into a single
weighted severity score and confidence rating.
"""


def calculate_combined_score(enrichment_results: list) -> tuple[float, float]:
    """
    Calculate combined severity score from multiple enrichment sources.

    Scoring weights:
    - VirusTotal: 0.40 (most comprehensive malware analysis)
    - AbuseIPDB: 0.30 (network abuse intelligence)
    - AlienVault OTX: 0.30 (community threat intelligence)

    Returns: (severity_score, confidence)
    """
    WEIGHTS = {
        "virustotal": 0.40,
        "abuseipdb": 0.30,
        "otx": 0.30,
    }

    total_weight = 0
    weighted_score = 0
    weighted_confidence = 0

    for result in enrichment_results:
        weight = WEIGHTS.get(result.source, 0.2)
        weighted_score += result.score * weight
        weighted_confidence += result.confidence * weight
        total_weight += weight

    if total_weight == 0:
        return 0.0, 0.0

    final_score = weighted_score / total_weight
    final_confidence = weighted_confidence / total_weight

    # Boost score if multiple sources agree on malicious
    malicious_count = sum(1 for r in enrichment_results if r.score > 5.0)
    if malicious_count >= 2:
        final_score = min(10.0, final_score * 1.2)
        final_confidence = min(1.0, final_confidence * 1.1)

    return round(final_score, 2), round(final_confidence, 2)


def severity_label(score: float) -> str:
    """Convert numeric score to severity label."""
    if score >= 8.0:
        return "critical"
    elif score >= 6.0:
        return "high"
    elif score >= 4.0:
        return "medium"
    elif score >= 2.0:
        return "low"
    return "info"
