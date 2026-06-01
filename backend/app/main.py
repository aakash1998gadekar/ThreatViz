from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from contextlib import asynccontextmanager
from loguru import logger

from backend.app.config import get_settings
from backend.app.database import init_db
from backend.app.routes.ioc import router as ioc_router
from backend.app.routes.dashboard import router as dashboard_router
from backend.app.routes.feeds import router as feeds_router
from backend.app.tasks.feed_ingestion import start_scheduler, stop_scheduler


settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Starting Threat Intelligence Dashboard...")
    await init_db()
    start_scheduler()
    logger.info(f"Demo mode: {settings.demo_mode}")
    yield
    stop_scheduler()
    logger.info("Shutting down...")


app = FastAPI(
    title="ThreatViz - Threat Intelligence Dashboard",
    description="A SOC analyst's threat intelligence aggregation and visualization platform",
    version="1.0.0",
    lifespan=lifespan,
)

# API routes
app.include_router(ioc_router, prefix="/api/ioc", tags=["IOC Analysis"])
app.include_router(dashboard_router, prefix="/api/dashboard", tags=["Dashboard"])
app.include_router(feeds_router, prefix="/api/feeds", tags=["Threat Feeds"])

# Serve frontend static files
app.mount("/static", StaticFiles(directory="frontend/static"), name="static")


@app.get("/", include_in_schema=False)
async def serve_frontend():
    return FileResponse("frontend/index.html")


@app.get("/health")
async def health_check():
    return {"status": "healthy", "demo_mode": settings.demo_mode}
