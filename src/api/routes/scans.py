"""
Package scanning endpoints.
"""
from fastapi import APIRouter, BackgroundTasks, HTTPException

from src.api.app import get_polling_service
from src.schemas.api import (
    RecentScansResponse,
    ScanPackageRequest,
    ScanResultResponse,
    ScanStatusResponse,
)

router = APIRouter()


@router.post("/package", response_model=ScanStatusResponse)
async def scan_package(
    request: ScanPackageRequest,
    background_tasks: BackgroundTasks,
) -> ScanStatusResponse:
    """
    Download and scan a package for malware.
    
    The scan runs asynchronously in the background.
    Use the returned scan_id to check results via GET /scan/{scan_id}.
    """
    service = get_polling_service()
    
    if not service.scanner:
        raise HTTPException(
            status_code=503,
            detail="YARA scanner not available. Install yara-python to enable scanning.",
        )
    
    scan_id = service.generate_scan_id(
        request.registry, request.package_name, request.version
    )
    
    # Queue the scan
    background_tasks.add_task(
        service.download_and_scan,
        scan_id=scan_id,
        registry=request.registry,
        package_name=request.package_name,
        version=request.version,
        auto_cleanup=request.auto_cleanup,
    )
    
    return ScanStatusResponse(
        scan_id=scan_id,
        status="queued",
        message=f"Scan queued for {request.package_name}@{request.version}",
    )


@router.get("/{scan_id}", response_model=ScanResultResponse)
async def get_scan_result(scan_id: str) -> ScanResultResponse:
    """Get scan results by scan ID."""
    service = get_polling_service()
    
    if not service.scanner:
        raise HTTPException(
            status_code=503,
            detail="YARA scanner not available",
        )
    
    result = service.scanner.get_scan_result(scan_id)
    
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    return ScanResultResponse(**result.to_dict())


@router.get("/recent", response_model=RecentScansResponse)
async def get_recent_scans(limit: int = 50) -> RecentScansResponse:
    """Get recent scan results."""
    service = get_polling_service()
    
    if not service.scanner:
        raise HTTPException(
            status_code=503,
            detail="YARA scanner not available",
        )
    
    limit = min(limit, 100)  # Cap at 100
    results = service.scanner.get_recent_scans(limit=limit)
    
    scans = [ScanResultResponse(**r.to_dict()) for r in results]
    
    return RecentScansResponse(scans=scans, total=len(scans))


@router.post("/reload-rules")
async def reload_yara_rules() -> dict:
    """Reload YARA rules from disk."""
    service = get_polling_service()
    
    if not service.scanner:
        raise HTTPException(
            status_code=503,
            detail="YARA scanner not available",
        )
    
    try:
        service.scanner.reload_rules()
        return {"status": "success", "message": "YARA rules reloaded"}
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Failed to reload rules: {str(e)}",
        )
