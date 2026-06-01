# ThreatViz - Project Instructions

## Project Overview
ThreatViz is a Threat Intelligence Dashboard built with Python (FastAPI) and vanilla HTML/JS frontend. It demonstrates SOC analyst skills through multi-source IOC enrichment, severity scoring, and threat visualization.

## Tech Stack
- **Backend**: Python 3.11+, FastAPI, SQLAlchemy (async), APScheduler
- **Frontend**: HTML/CSS/JS, Plotly.js, Leaflet.js
- **Database**: SQLite (dev) / PostgreSQL (prod)
- **Deployment**: Docker, GitHub Actions CI

## Development Commands

```bash
# Run locally (demo mode)
uvicorn backend.app.main:app --reload

# Run tests
pytest backend/tests/ -v

# Run with Docker
docker-compose up --build

# Lint
pip install ruff && ruff check backend/
```

## Key Architecture Decisions
- Demo mode with realistic sample data (works without API keys)
- Async enrichment via `asyncio.gather()` for parallel API calls
- Weighted scoring algorithm combining VirusTotal (40%), AbuseIPDB (30%), OTX (30%)
- Dark theme UI matching SOC tool industry standards
- No React build step — vanilla JS for instant clone-and-run

## API Keys (Optional)
Set in `.env` file. All are free-tier:
- VirusTotal: 4 req/min
- AbuseIPDB: 1000 queries/day
- AlienVault OTX: Unlimited

## Folder Conventions
- `backend/app/services/` — One file per external API integration
- `backend/app/routes/` — FastAPI route handlers
- `backend/app/models/` — SQLAlchemy models + Pydantic schemas
- `frontend/static/` — CSS, JS, images
