"""Demo data provider.

Generates realistic-looking threat intelligence data for demonstration
purposes when API keys are not configured.
"""
import random
from datetime import datetime, timedelta

random.seed(42)  # Deterministic demo data


def get_demo_dashboard_stats() -> dict:
    return {
        "total_iocs": 1247,
        "critical_iocs": 89,
        "high_iocs": 234,
        "medium_iocs": 412,
        "low_iocs": 512,
        "recent_iocs": [
            {"value": "185.220.101.34", "type": "ip", "severity": 9.2, "country": "DE"},
            {"value": "malware-c2.evil.ru", "type": "domain", "severity": 8.7, "country": "RU"},
            {"value": "45.155.205.233", "type": "ip", "severity": 8.4, "country": "NL"},
            {"value": "d41d8cd98f00b204e9800998ecf8427e", "type": "hash", "severity": 7.9, "country": None},
            {"value": "192.168.100.5", "type": "ip", "severity": 7.5, "country": "CN"},
            {"value": "phishing-kit.example.com", "type": "domain", "severity": 7.2, "country": "US"},
            {"value": "http://evil.site/payload.exe", "type": "url", "severity": 6.8, "country": "UA"},
            {"value": "103.224.182.250", "type": "ip", "severity": 6.5, "country": "VN"},
            {"value": "5d41402abc4b2a76b9719d911017c592", "type": "hash", "severity": 5.9, "country": None},
            {"value": "brute-force.scanner.io", "type": "domain", "severity": 5.4, "country": "BR"},
        ],
    }


def get_demo_geo_data() -> list:
    """Generate demo geographic threat data."""
    threat_locations = [
        {"value": "185.220.101.34", "lat": 51.2993, "lon": 9.491, "country": "DE", "severity": 9.2},
        {"value": "45.155.205.233", "lat": 52.3676, "lon": 4.9041, "country": "NL", "severity": 8.4},
        {"value": "103.224.182.250", "lat": 14.0583, "lon": 108.2772, "country": "VN", "severity": 6.5},
        {"value": "91.243.44.89", "lat": 48.3794, "lon": 31.1656, "country": "UA", "severity": 7.8},
        {"value": "45.227.255.99", "lat": -14.235, "lon": -51.9253, "country": "BR", "severity": 5.4},
        {"value": "218.92.0.118", "lat": 35.8617, "lon": 104.1954, "country": "CN", "severity": 8.9},
        {"value": "5.188.86.114", "lat": 61.524, "lon": 105.3188, "country": "RU", "severity": 9.1},
        {"value": "176.111.174.72", "lat": 48.3794, "lon": 31.1656, "country": "UA", "severity": 7.3},
        {"value": "162.247.74.7", "lat": 37.0902, "lon": -95.7129, "country": "US", "severity": 4.2},
        {"value": "185.100.87.174", "lat": 52.5200, "lon": 13.4050, "country": "DE", "severity": 6.7},
        {"value": "195.54.160.135", "lat": 55.7558, "lon": 37.6173, "country": "RU", "severity": 8.3},
        {"value": "89.248.167.131", "lat": 52.3676, "lon": 4.9041, "country": "NL", "severity": 7.1},
        {"value": "222.187.238.58", "lat": 31.2304, "lon": 121.4737, "country": "CN", "severity": 7.6},
        {"value": "141.98.10.60", "lat": 47.1625, "lon": 19.5033, "country": "HU", "severity": 6.2},
        {"value": "193.42.33.50", "lat": 51.5074, "lon": -0.1278, "country": "GB", "severity": 5.8},
        {"value": "80.82.77.139", "lat": 52.3676, "lon": 4.9041, "country": "NL", "severity": 8.0},
        {"value": "112.85.42.88", "lat": 32.0603, "lon": 118.7969, "country": "CN", "severity": 7.4},
        {"value": "179.43.175.45", "lat": 46.8182, "lon": 8.2275, "country": "CH", "severity": 5.5},
        {"value": "31.184.198.71", "lat": 59.9343, "lon": 30.3351, "country": "RU", "severity": 8.8},
        {"value": "211.253.10.72", "lat": 35.9078, "lon": 127.7669, "country": "KR", "severity": 4.8},
    ]
    return threat_locations


def get_demo_mitre_heatmap() -> list:
    """Generate demo MITRE ATT&CK heatmap data."""
    techniques = [
        {"technique": "T1059", "name": "Command and Scripting Interpreter", "tactic": "Execution", "count": 156},
        {"technique": "T1566", "name": "Phishing", "tactic": "Initial Access", "count": 134},
        {"technique": "T1071", "name": "Application Layer Protocol", "tactic": "Command and Control", "count": 128},
        {"technique": "T1486", "name": "Data Encrypted for Impact", "tactic": "Impact", "count": 98},
        {"technique": "T1105", "name": "Ingress Tool Transfer", "tactic": "Command and Control", "count": 95},
        {"technique": "T1027", "name": "Obfuscated Files or Information", "tactic": "Defense Evasion", "count": 89},
        {"technique": "T1055", "name": "Process Injection", "tactic": "Defense Evasion", "count": 82},
        {"technique": "T1082", "name": "System Information Discovery", "tactic": "Discovery", "count": 76},
        {"technique": "T1053", "name": "Scheduled Task/Job", "tactic": "Persistence", "count": 71},
        {"technique": "T1021", "name": "Remote Services", "tactic": "Lateral Movement", "count": 67},
        {"technique": "T1547", "name": "Boot or Logon Autostart Execution", "tactic": "Persistence", "count": 63},
        {"technique": "T1003", "name": "OS Credential Dumping", "tactic": "Credential Access", "count": 58},
        {"technique": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access", "count": 54},
        {"technique": "T1078", "name": "Valid Accounts", "tactic": "Initial Access", "count": 49},
        {"technique": "T1562", "name": "Impair Defenses", "tactic": "Defense Evasion", "count": 45},
        {"technique": "T1048", "name": "Exfiltration Over Alternative Protocol", "tactic": "Exfiltration", "count": 41},
        {"technique": "T1036", "name": "Masquerading", "tactic": "Defense Evasion", "count": 38},
        {"technique": "T1070", "name": "Indicator Removal", "tactic": "Defense Evasion", "count": 35},
        {"technique": "T1133", "name": "External Remote Services", "tactic": "Initial Access", "count": 32},
        {"technique": "T1041", "name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration", "count": 28},
    ]
    return techniques


def get_demo_timeline() -> list:
    """Generate demo timeline data for the last 30 days."""
    base_date = datetime(2026, 6, 1)
    timeline = []
    for i in range(30):
        date = base_date - timedelta(days=i)
        count = random.randint(20, 80)
        avg_severity = round(random.uniform(3.5, 7.5), 2)
        timeline.append({
            "date": date.strftime("%Y-%m-%d"),
            "count": count,
            "avg_severity": avg_severity,
        })
    return list(reversed(timeline))


def get_demo_severity_distribution() -> list:
    """Generate demo severity distribution."""
    return [
        {"severity": "critical", "count": 89, "color": "#dc2626"},
        {"severity": "high", "count": 234, "color": "#f97316"},
        {"severity": "medium", "count": 412, "color": "#eab308"},
        {"severity": "low", "count": 512, "color": "#22c55e"},
    ]


def get_demo_feeds() -> list:
    """Generate demo feed list."""
    return [
        {"name": "AlienVault OTX Pulses", "source": "otx", "ioc_count": 456, "last_updated": "2026-06-01T08:30:00Z", "status": "active"},
        {"name": "Abuse.ch URLhaus", "source": "urlhaus", "ioc_count": 312, "last_updated": "2026-06-01T07:15:00Z", "status": "active"},
        {"name": "Abuse.ch ThreatFox", "source": "threatfox", "ioc_count": 189, "last_updated": "2026-06-01T06:45:00Z", "status": "active"},
        {"name": "Emerging Threats", "source": "et", "ioc_count": 167, "last_updated": "2026-05-31T22:00:00Z", "status": "active"},
        {"name": "Feodo Tracker", "source": "feodo", "ioc_count": 123, "last_updated": "2026-05-31T20:00:00Z", "status": "active"},
    ]


def get_demo_recent_iocs(limit: int = 50) -> list:
    """Generate demo recent IOCs from feeds."""
    ioc_samples = [
        {"value": "185.220.101.34", "type": "ip", "severity": 9.2, "source": "otx", "tags": ["tor", "malicious"]},
        {"value": "malware-c2.evil.ru", "type": "domain", "severity": 8.7, "source": "threatfox", "tags": ["c2", "cobalt_strike"]},
        {"value": "45.155.205.233", "type": "ip", "severity": 8.4, "source": "abuseipdb", "tags": ["brute_force"]},
        {"value": "http://evil.site/loader.exe", "type": "url", "severity": 8.1, "source": "urlhaus", "tags": ["malware_download"]},
        {"value": "d41d8cd98f00b204e9800998ecf8427e", "type": "hash", "severity": 7.9, "source": "threatfox", "tags": ["emotet"]},
        {"value": "91.243.44.89", "type": "ip", "severity": 7.8, "source": "otx", "tags": ["apt", "scanning"]},
        {"value": "218.92.0.118", "type": "ip", "severity": 8.9, "source": "otx", "tags": ["apt41", "china"]},
        {"value": "phishing-kit.example.com", "type": "domain", "severity": 7.2, "source": "urlhaus", "tags": ["phishing"]},
        {"value": "5.188.86.114", "type": "ip", "severity": 9.1, "source": "feodo", "tags": ["botnet", "dridex"]},
        {"value": "http://download.malware.top/rat.zip", "type": "url", "severity": 7.5, "source": "urlhaus", "tags": ["rat"]},
        {"value": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6", "type": "hash", "severity": 6.8, "source": "threatfox", "tags": ["raccoon_stealer"]},
        {"value": "195.54.160.135", "type": "ip", "severity": 8.3, "source": "otx", "tags": ["apt29", "russia"]},
        {"value": "cryptominer.pool.xyz", "type": "domain", "severity": 5.5, "source": "otx", "tags": ["cryptomining"]},
        {"value": "103.224.182.250", "type": "ip", "severity": 6.5, "source": "abuseipdb", "tags": ["ssh_brute_force"]},
        {"value": "http://phish.site/login.html", "type": "url", "severity": 7.0, "source": "urlhaus", "tags": ["phishing", "credential_harvesting"]},
    ]

    # Repeat to fill limit
    result = []
    for i in range(min(limit, 50)):
        item = ioc_samples[i % len(ioc_samples)].copy()
        item["timestamp"] = f"2026-06-01T{8 - (i // 6):02d}:{(i * 7) % 60:02d}:00Z"
        result.append(item)

    return result
