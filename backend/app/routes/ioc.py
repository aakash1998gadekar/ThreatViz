from fastapi import APIRouter, HTTPException, Query
from backend.app.models.schemas import IOCRequest, IOCResponse
from backend.app.services.enrichment import enrich_ioc
from backend.app.utils.ioc_helpers import detect_ioc_type, sanitize_ioc_value
from backend.app.config import get_settings

router = APIRouter()
settings = get_settings()


@router.post("/enrich", response_model=IOCResponse)
async def enrich_indicator(request: IOCRequest):
    """Enrich an IOC (IP, domain, URL, or hash) using multiple threat intelligence sources."""
    value = sanitize_ioc_value(request.value)
    if not value:
        raise HTTPException(status_code=400, detail="IOC value cannot be empty")

    ioc_type = request.ioc_type or detect_ioc_type(value)
    if ioc_type == "unknown":
        raise HTTPException(status_code=400, detail="Could not detect IOC type. Please specify ioc_type.")

    result = await enrich_ioc(value, ioc_type)
    return result


@router.get("/search")
async def search_iocs(
    query: str = Query(..., min_length=1, description="Search term"),
    ioc_type: str = Query(None, description="Filter by type: ip, domain, url, hash"),
    min_severity: float = Query(0, ge=0, le=10, description="Minimum severity score"),
    limit: int = Query(50, ge=1, le=200, description="Results limit"),
    offset: int = Query(0, ge=0, description="Pagination offset"),
):
    """Search stored IOCs with filtering."""
    from backend.app.services.ioc_store import search_stored_iocs

    results = await search_stored_iocs(query, ioc_type, min_severity, limit, offset)
    return results


@router.get("/export")
async def export_iocs(
    format: str = Query("json", description="Export format: json or csv"),
    min_severity: float = Query(0, ge=0, le=10),
):
    """Export IOCs as JSON or CSV."""
    from backend.app.services.ioc_store import export_iocs_data
    from fastapi.responses import Response

    data, content_type = await export_iocs_data(format, min_severity)
    filename = f"threat_intel_export.{format}"
    return Response(
        content=data,
        media_type=content_type,
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )
