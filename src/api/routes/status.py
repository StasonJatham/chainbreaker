"""
Status endpoints.
"""
from fastapi import APIRouter

from src.api.app import get_polling_service
from src.schemas.api import StatusResponse

router = APIRouter()


@router.get("/status", response_model=StatusResponse)
async def get_status() -> StatusResponse:
    """Get service status and metrics."""
    service = get_polling_service()
    return service.get_status()
