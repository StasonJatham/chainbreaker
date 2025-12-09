"""
API request and response schemas.
"""
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, HttpUrl

from src.models.registry import RegistryType
from src.models.scan import ScanSeverity


# Webhook Schemas

class WebhookSubscribeRequest(BaseModel):
    """Request to subscribe a webhook."""

    url: HttpUrl = Field(..., description="Webhook callback URL")
    registries: Optional[List[RegistryType]] = Field(
        None,
        description="Filter by registries (None = all)",
    )


class WebhookSubscribeResponse(BaseModel):
    """Response after webhook subscription."""

    status: str = Field(..., description="Subscription status")
    url: str = Field(..., description="Subscribed URL")
    registries: Optional[List[RegistryType]] = Field(
        None,
        description="Registry filters",
    )
    total_subscriptions: int = Field(..., description="Total active subscriptions")


class WebhookUnsubscribeRequest(BaseModel):
    """Request to unsubscribe a webhook."""

    url: str = Field(..., description="Webhook URL to remove")


class WebhookListResponse(BaseModel):
    """Response listing all webhook subscriptions."""

    subscriptions: List[Dict[str, Any]] = Field(
        ...,
        description="List of subscriptions",
    )
    total: int = Field(..., description="Total count")


# Scan Schemas

class ScanPackageRequest(BaseModel):
    """Request to scan a package."""

    registry: RegistryType = Field(..., description="Package registry")
    package_name: str = Field(..., description="Package name")
    version: str = Field(..., description="Package version")
    auto_cleanup: bool = Field(
        True,
        description="Cleanup files after scan",
    )

    model_config = {
        "json_schema_extra": {
            "example": {
                "registry": "npm",
                "package_name": "express",
                "version": "4.18.2",
                "auto_cleanup": True,
            }
        }
    }


class ScanStatusResponse(BaseModel):
    """Response with scan status."""

    scan_id: str = Field(..., description="Unique scan identifier")
    status: str = Field(..., description="Scan status")
    message: Optional[str] = Field(None, description="Status message")


class ScanResultResponse(BaseModel):
    """Response with full scan results."""

    scan_id: str
    registry: str
    package_name: str
    version: str
    is_clean: bool
    scanned_files: int
    matches_count: int
    max_severity: Optional[str]
    matches: List[Dict[str, Any]]
    errors: List[str]
    scan_time_seconds: float
    timestamp: str


class RecentScansResponse(BaseModel):
    """Response with recent scan results."""

    scans: List[ScanResultResponse] = Field(..., description="Recent scans")
    total: int = Field(..., description="Total count")


# Status Schemas

class RegistryStatusDetail(BaseModel):
    """Status details for a single registry."""

    interval: int = Field(..., description="Polling interval in seconds")
    type: str = Field(..., description="Registry type")
    last_seq: Optional[int] = Field(None, description="Last sequence (npm)")
    last_timestamp: Optional[str] = Field(None, description="Last timestamp")


class StatusResponse(BaseModel):
    """Overall service status response."""

    is_running: bool = Field(..., description="Service is running")
    enabled_registries: List[str] = Field(..., description="Active registries")
    websocket_connections: int = Field(..., description="Active WebSocket connections")
    webhook_subscriptions: int = Field(..., description="Active webhook subscriptions")
    yara_available: bool = Field(..., description="YARA scanning available")
    registries: Dict[str, RegistryStatusDetail] = Field(
        ...,
        description="Per-registry status",
    )


# WebSocket Schemas

class WebSocketMessage(BaseModel):
    """WebSocket message format."""

    type: str = Field(..., description="Message type")
    data: Dict[str, Any] = Field(default_factory=dict, description="Message data")


class ScanAlertMessage(BaseModel):
    """Alert message for scan threats."""

    type: str = "scan_alert"
    scan_id: str
    registry: str
    package_name: str
    version: str
    matches: int
    max_severity: str
    timestamp: str
