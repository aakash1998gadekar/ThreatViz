"""Tests for the IOC enrichment services."""
import pytest
from backend.app.services.scoring import calculate_combined_score, severity_label
from backend.app.services.virustotal import _demo_vt_result
from backend.app.services.abuseipdb import _demo_abuseipdb_result
from backend.app.services.otx import _demo_otx_result
from backend.app.utils.ioc_helpers import detect_ioc_type, sanitize_ioc_value
from backend.app.models.schemas import EnrichmentResult


class TestIOCDetection:
    def test_detect_ipv4(self):
        assert detect_ioc_type("8.8.8.8") == "ip"
        assert detect_ioc_type("192.168.1.1") == "ip"

    def test_detect_domain(self):
        assert detect_ioc_type("evil.com") == "domain"
        assert detect_ioc_type("malware.example.org") == "domain"

    def test_detect_url(self):
        assert detect_ioc_type("http://evil.com/payload") == "url"
        assert detect_ioc_type("https://phish.site/login") == "url"

    def test_detect_md5_hash(self):
        assert detect_ioc_type("d41d8cd98f00b204e9800998ecf8427e") == "hash"

    def test_detect_sha256_hash(self):
        assert detect_ioc_type("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == "hash"

    def test_detect_unknown(self):
        assert detect_ioc_type("not_an_ioc") == "unknown"

    def test_sanitize_removes_control_chars(self):
        assert sanitize_ioc_value("evil\x00.com") == "evil.com"

    def test_sanitize_trims_whitespace(self):
        assert sanitize_ioc_value("  8.8.8.8  ") == "8.8.8.8"

    def test_sanitize_limits_length(self):
        long_input = "a" * 5000
        assert len(sanitize_ioc_value(long_input)) == 2048


class TestScoring:
    def test_combined_score_single_source(self):
        results = [
            EnrichmentResult(source="virustotal", score=8.0, confidence=0.9, details={}, tags=["malicious"])
        ]
        score, confidence = calculate_combined_score(results)
        assert score == 8.0
        assert confidence == 0.9

    def test_combined_score_multiple_sources(self):
        results = [
            EnrichmentResult(source="virustotal", score=7.0, confidence=0.85, details={}, tags=["malicious"]),
            EnrichmentResult(source="abuseipdb", score=8.0, confidence=0.9, details={}, tags=["malicious"]),
            EnrichmentResult(source="otx", score=6.0, confidence=0.7, details={}, tags=["suspicious"]),
        ]
        score, confidence = calculate_combined_score(results)
        assert 6.0 <= score <= 10.0
        assert 0.5 <= confidence <= 1.0

    def test_combined_score_boost_on_agreement(self):
        """Score should be boosted when multiple sources agree on malicious."""
        results = [
            EnrichmentResult(source="virustotal", score=7.0, confidence=0.8, details={}, tags=[]),
            EnrichmentResult(source="abuseipdb", score=6.5, confidence=0.8, details={}, tags=[]),
            EnrichmentResult(source="otx", score=6.0, confidence=0.7, details={}, tags=[]),
        ]
        score, _ = calculate_combined_score(results)
        # Boosted because 3 sources > 5.0
        assert score > 6.5

    def test_severity_labels(self):
        assert severity_label(9.0) == "critical"
        assert severity_label(7.0) == "high"
        assert severity_label(5.0) == "medium"
        assert severity_label(3.0) == "low"
        assert severity_label(1.0) == "info"


class TestDemoData:
    def test_vt_demo_returns_result(self):
        result = _demo_vt_result("8.8.8.8", "ip")
        assert result.source == "virustotal"
        assert 0 <= result.score <= 10
        assert len(result.tags) > 0

    def test_abuseipdb_demo_returns_result(self):
        result = _demo_abuseipdb_result("185.220.101.34")
        assert result.source == "abuseipdb"
        assert 0 <= result.score <= 10
        assert "country_code" in result.details

    def test_otx_demo_returns_result(self):
        result = _demo_otx_result("evil.com", "domain")
        assert result.source == "otx"
        assert 0 <= result.score <= 10
        assert isinstance(result.mitre_techniques, list)

    def test_demo_results_are_deterministic(self):
        """Same input should give same output."""
        r1 = _demo_vt_result("8.8.8.8", "ip")
        r2 = _demo_vt_result("8.8.8.8", "ip")
        assert r1.score == r2.score
        assert r1.tags == r2.tags
