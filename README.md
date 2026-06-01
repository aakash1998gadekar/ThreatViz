# 🛡️ ThreatViz — Threat Intelligence Dashboard

<p align="center">
  <img src="frontend/static/img/banner.svg" alt="ThreatViz Banner" width="100%" />
</p>

<p align="center">
  <strong>A Real-Time Threat Intelligence Aggregation & Visualization Platform for SOC Analysts</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.11+-blue?logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/FastAPI-0.111-009688?logo=fastapi&logoColor=white" />
  <img src="https://img.shields.io/badge/MITRE_ATT%26CK-Integrated-red?logo=data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI+PC9zdmc+" />
  <img src="https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker&logoColor=white" />
  <img src="https://img.shields.io/badge/License-MIT-green" />
  <img src="https://img.shields.io/github/actions/workflow/status/Aakash/threatviz/ci.yml?label=CI&logo=github" />
</p>

<p align="center">
  <a href="#-demo">Demo</a> •
  <a href="#-features">Features</a> •
  <a href="#-quick-start">Quick Start</a> •
  <a href="#-architecture">Architecture</a> •
  <a href="#-api-reference">API</a> •
  <a href="#-soc-skills-demonstrated">SOC Skills</a>
</p>

---

## 📖 What is ThreatViz?

**ThreatViz** is a portfolio-grade Threat Intelligence Dashboard that demonstrates real-world SOC (Security Operations Center) analyst skills. It aggregates Indicators of Compromise (IOCs) from multiple threat intelligence sources, calculates risk scores using a weighted algorithm, and visualizes threats through an interactive dark-themed dashboard.

### The Problem It Solves:
SOC analysts juggle between multiple threat intel platforms (VirusTotal, AbuseIPDB, OTX) to assess a single IOC. ThreatViz **automates multi-source correlation** — enriching IPs, domains, URLs, and file hashes against 3+ sources simultaneously, then presenting a unified severity score with MITRE ATT&CK context.

---

## 🎬 Demo

### 🖥️ Dashboard Overview
> Real-time threat metrics with severity KPIs, activity timeline, and IOC distribution

![Dashboard Overview](frontend/static/img/screenshot-overview.png)

### 🔍 IOC Enrichment Search  
> Query any IP, domain, URL, or hash — get instant multi-source analysis

![IOC Search](frontend/static/img/screenshot-search.png)

### 🌍 Geographic Threat Map
> Interactive map showing global threat actor infrastructure with severity-scaled markers

![Threat Map](frontend/static/img/screenshot-map.png)

### 🎯 MITRE ATT&CK Heatmap
> Technique frequency visualization mapped to ATT&CK framework tactics

![MITRE ATT&CK](frontend/static/img/screenshot-mitre.png)

### 📡 Live Threat Feeds
> Auto-ingested IOCs from OTX, URLhaus, ThreatFox with real-time table

![Threat Feeds](frontend/static/img/screenshot-feeds.png)

> 🎥 **Video Demo**: [Watch the full walkthrough on LinkedIn](https://linkedin.com/in/Aakash)

---

## ✨ Features

| Feature | Description | SOC Relevance |
|---------|-------------|---------------|
| 🔎 **Multi-Source IOC Enrichment** | Query IPs, domains, URLs, hashes against VirusTotal, AbuseIPDB, AlienVault OTX in parallel | Threat intelligence gathering |
| ⚖️ **Weighted Severity Scoring** | Combined score: VT (40%) + AbuseIPDB (30%) + OTX (30%) with agreement boosting | Risk prioritization |
| 🌍 **Geographic Threat Map** | Interactive Leaflet.js map with GeoIP markers colored by severity | Attack surface visibility |
| 🎯 **MITRE ATT&CK Heatmap** | Horizontal bar chart of observed techniques by tactic category | Framework knowledge |
| 📈 **Threat Activity Timeline** | 30-day trend chart with IOC volume + avg severity overlay | Trend analysis |
| 📡 **Automated Feed Ingestion** | Scheduled pulls from OTX, URLhaus, ThreatFox via APScheduler | Automation skills |
| 📊 **Real-Time Dashboard** | Auto-refreshing KPIs, charts, and IOC tables (60s interval) | Monitoring workflows |
| 📤 **SIEM-Ready Export** | Download IOCs as JSON or CSV with severity filtering | Integration skills |
| 🐳 **Docker Deployment** | Single `docker-compose up` for production-ready deployment | DevOps awareness |
| ✅ **Demo Mode** | Full functionality with realistic data — **no API keys needed** | Instant evaluation |

---

## 🚀 Quick Start

### Prerequisites
- Python 3.9+ (tested on 3.9, 3.11, 3.12)
- pip

### Option 1: Local Development

```bash
# Clone the repository
git clone https://github.com/Aakash/threatviz.git
cd threatviz

# Create virtual environment
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Copy environment template
cp .env.example .env

# Run (demo mode — no API keys needed!)
uvicorn backend.app.main:app --reload
```

🎉 Open **http://localhost:8000** — the dashboard loads with realistic demo data instantly.

### Option 2: Docker (One Command)

```bash
docker-compose up --build
```

### Option 3: With Real API Keys

Edit `.env` to add free-tier API keys:

```env
DEMO_MODE=false
VIRUSTOTAL_API_KEY=your_key_here
ABUSEIPDB_API_KEY=your_key_here
OTX_API_KEY=your_key_here
```

| Service | Free Tier | Sign Up |
|---------|-----------|---------|
| VirusTotal | 4 requests/min | [virustotal.com](https://www.virustotal.com/gui/join-us) |
| AbuseIPDB | 1000 queries/day | [abuseipdb.com](https://www.abuseipdb.com/register) |
| AlienVault OTX | Unlimited | [otx.alienvault.com](https://otx.alienvault.com/api) |

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│  FRONTEND (Vanilla HTML/JS — No Build Step)                     │
│  ┌───────────┐  ┌──────────────┐  ┌────────────────────────┐   │
│  │ Plotly.js │  │ Leaflet.js   │  │ Dark Theme CSS         │   │
│  │ Charts    │  │ Geo Map      │  │ (SOC Industry Standard)│   │
│  └───────────┘  └──────────────┘  └────────────────────────┘   │
└──────────────────────────┬──────────────────────────────────────┘
                           │ REST API (JSON)
┌──────────────────────────▼──────────────────────────────────────┐
│  BACKEND (Python FastAPI — Async)                                │
│                                                                  │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │  Enrichment Orchestrator (asyncio.gather — parallel)     │    │
│  │  ┌──────────────┐ ┌──────────────┐ ┌────────────────┐  │    │
│  │  │ VirusTotal   │ │  AbuseIPDB   │ │ AlienVault OTX │  │    │
│  │  │ (40% weight) │ │ (30% weight) │ │  (30% weight)  │  │    │
│  │  └──────────────┘ └──────────────┘ └────────────────┘  │    │
│  └─────────────────────────┬───────────────────────────────┘    │
│                            │                                     │
│  ┌─────────────────────────▼───────────────────────────────┐    │
│  │  Scoring Engine                                          │    │
│  │  • Weighted multi-source aggregation                     │    │
│  │  • Agreement boost (2+ sources = higher confidence)      │    │
│  │  • Severity: Critical/High/Medium/Low classification     │    │
│  └─────────────────────────┬───────────────────────────────┘    │
│                            │                                     │
│  ┌─────────────────────────▼───────────────────────────────┐    │
│  │  Data Layer                                              │    │
│  │  SQLite (dev) │ PostgreSQL (prod) │ APScheduler (feeds)  │    │
│  └─────────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────────┘
```

### How the Scoring Algorithm Works

```python
# Weighted severity calculation
score = (vt_score × 0.40) + (abuseipdb_score × 0.30) + (otx_score × 0.30)

# Agreement boost: when 2+ sources rate > 5.0
if malicious_sources >= 2:
    score *= 1.2  # 20% boost for corroboration

# Classification
Critical ≥ 8.0 | High ≥ 6.0 | Medium ≥ 4.0 | Low < 4.0
```

---

## 📡 API Reference

Interactive Swagger docs at **http://localhost:8000/docs** when running.

### Key Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/ioc/enrich` | Enrich a single IOC (IP/domain/URL/hash) against all sources |
| `GET` | `/api/ioc/search?query=...` | Search stored IOCs with type/severity filters |
| `GET` | `/api/ioc/export?format=json` | Export IOCs as JSON or CSV |
| `GET` | `/api/dashboard/stats` | Dashboard KPI statistics |
| `GET` | `/api/dashboard/geo` | Geographic threat distribution |
| `GET` | `/api/dashboard/mitre` | MITRE ATT&CK technique frequency |
| `GET` | `/api/dashboard/timeline` | 30-day activity trend |
| `GET` | `/api/feeds/active` | List active threat intelligence feeds |
| `GET` | `/api/feeds/recent` | Latest ingested IOCs from feeds |
| `GET` | `/health` | Health check endpoint |

### Example: Enrich an IP

```bash
curl -X POST http://localhost:8000/api/ioc/enrich \
  -H "Content-Type: application/json" \
  -d '{"value": "185.220.101.34"}'
```

**Response:**
```json
{
  "value": "185.220.101.34",
  "ioc_type": "ip",
  "severity_score": 4.08,
  "confidence": 0.76,
  "sources": {
    "virustotal": {"score": 2.4, "details": {"malicious_detections": 14}},
    "abuseipdb": {"score": 0.4, "details": {"abuse_confidence_score": 4}},
    "otx": {"score": 10.0, "details": {"pulse_count": 8, "adversary": ["APT29"]}}
  },
  "mitre_techniques": ["T1055", "T1082", "T1027", "T1566"],
  "geo_info": {"country_code": "IN", "latitude": 20.09, "longitude": 78.46}
}
```

---

## 📂 Project Structure

```
threatviz/
├── backend/
│   ├── app/
│   │   ├── main.py                    # FastAPI app + lifespan
│   │   ├── config.py                  # Pydantic settings (.env)
│   │   ├── database.py                # SQLAlchemy async engine
│   │   ├── models/
│   │   │   ├── ioc.py                 # DB models (IOC, ThreatFeed)
│   │   │   └── schemas.py            # Request/response schemas
│   │   ├── routes/
│   │   │   ├── ioc.py                 # /api/ioc/* endpoints
│   │   │   ├── dashboard.py           # /api/dashboard/* endpoints
│   │   │   └── feeds.py              # /api/feeds/* endpoints
│   │   ├── services/
│   │   │   ├── enrichment.py          # ⭐ Multi-source orchestrator
│   │   │   ├── virustotal.py          # VirusTotal API integration
│   │   │   ├── abuseipdb.py           # AbuseIPDB API integration
│   │   │   ├── otx.py                # AlienVault OTX integration
│   │   │   ├── scoring.py            # ⭐ Severity scoring algorithm
│   │   │   ├── ioc_store.py          # Database CRUD + export
│   │   │   ├── dashboard_service.py   # Aggregation queries
│   │   │   ├── feed_service.py        # Feed management
│   │   │   └── demo_data.py          # Realistic sample data
│   │   ├── tasks/
│   │   │   └── feed_ingestion.py     # APScheduler feed polling
│   │   └── utils/
│   │       └── ioc_helpers.py         # IOC type detection + sanitization
│   └── tests/
│       └── test_enrichment.py         # 17 unit tests
├── frontend/
│   ├── index.html                     # Dashboard SPA
│   └── static/
│       ├── css/style.css              # Dark theme (400+ lines)
│       ├── js/dashboard.js            # Charts, map, API calls
│       └── img/                       # Screenshots
├── .github/workflows/ci.yml          # GitHub Actions (test + Docker)
├── Dockerfile                         # Production container
├── docker-compose.yml                 # One-command deployment
├── requirements.txt                   # Python dependencies
├── .env.example                       # API key template
├── .gitignore
└── README.md
```

---

## 🎯 SOC Skills Demonstrated

This project showcases the following SOC analyst competencies:

| Skill Category | Implementation |
|----------------|----------------|
| **Threat Intelligence** | Multi-source IOC enrichment (VirusTotal, AbuseIPDB, OTX) with async parallel queries |
| **MITRE ATT&CK** | Technique extraction from OTX pulses + heatmap visualization by tactic |
| **Incident Prioritization** | Weighted scoring algorithm with confidence levels and agreement boosting |
| **Network Analysis** | GeoIP threat mapping, country-level attribution, ISP identification |
| **Automation** | Scheduled feed ingestion (APScheduler), auto-refresh dashboard, parallel API calls |
| **Data Correlation** | Cross-source IOC matching, tag aggregation, temporal analysis |
| **Reporting** | SIEM-compatible JSON/CSV export with severity filtering |
| **API Development** | RESTful design, OpenAPI/Swagger docs, input validation |
| **Infrastructure** | Docker containerization, CI/CD pipeline, environment management |

---

## 🧪 Running Tests

```bash
# Activate virtual environment
source venv/bin/activate

# Run all tests
pytest backend/tests/ -v

# Expected output: 17 passed ✅
```

---

## 🛠️ Tech Stack

| Layer | Technology | Why |
|-------|-----------|-----|
| Backend | FastAPI (Python) | Async support, auto-generated OpenAPI docs, modern Python |
| Database | SQLAlchemy + SQLite/PostgreSQL | Async ORM, zero-config dev with SQLite |
| Frontend | Vanilla HTML/JS | No build step — clone and run instantly |
| Charts | Plotly.js | Interactive, professional data viz |
| Maps | Leaflet.js + CARTO tiles | Dark-themed geo visualization |
| Scheduling | APScheduler | Lightweight feed polling without Celery/Redis |
| CI/CD | GitHub Actions | Test matrix (Python 3.11/3.12) + Docker verification |
| Deployment | Docker Compose | Single-command production deployment |

---

## 🗺️ Roadmap

- [ ] Add Shodan integration for attack surface data
- [ ] STIX/TAXII feed support
- [ ] User authentication with role-based access
- [ ] Alert system (email/Slack on critical IOCs)
- [ ] Historical trend analysis with ML anomaly detection
- [ ] Knowledge graph visualization (IOC relationships)
- [ ] Integration with TheHive for incident ticketing

---

## 📄 License

MIT License — free for personal and commercial use.

---

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/shodan-integration`)
3. Write tests for new functionality
4. Commit changes (`git commit -m 'Add Shodan service'`)
5. Push and open a Pull Request

---

## 👤 Author

**Aakash Gadekar** — Security Analyst

- LinkedIn: [linkedin.com/in/Aakash](https://linkedin.com/in/Aakash)
- GitHub: [github.com/Aakash](https://github.com/Aakash)

---

<p align="center">
  ⭐ If this project helped you, give it a star!
</p>
