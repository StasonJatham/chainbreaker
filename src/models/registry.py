"""
Domain models for package registry monitoring.
"""
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, HttpUrl


class RegistryType(str, Enum):
    """Supported package registry types."""

    NPM = "npm"
    PYPI = "pypi"
    GO = "go"
    MAVEN = "maven"
    CARGO = "cargo"


class RegistryChange(BaseModel):
    """Unified model for package registry change events."""

    registry: RegistryType = Field(..., description="Source registry")
    package_name: str = Field(..., description="Package identifier")
    version: Optional[str] = Field(None, description="Package version")
    timestamp: datetime = Field(
        default_factory=datetime.utcnow,
        description="Change timestamp",
    )
    metadata: Dict[str, Any] = Field(
        default_factory=dict,
        description="Registry-specific metadata",
    )
    seq: Optional[int] = Field(None, description="Sequence number (npm)")

    model_config = {
        "json_encoders": {datetime: lambda v: v.isoformat()},
        "json_schema_extra": {
            "example": {
                "registry": "npm",
                "package_name": "express",
                "version": "4.18.2",
                "timestamp": "2025-12-09T10:30:00",
                "metadata": {"description": "Fast web framework"},
                "seq": 12345,
            }
        },
    }


class WebhookSubscription(BaseModel):
    """Model for webhook subscription configuration."""

    url: HttpUrl = Field(..., description="Webhook callback URL")
    registries: Optional[List[RegistryType]] = Field(
        None,
        description="Filter by specific registries (None = all)",
    )

    model_config = {
        "json_schema_extra": {
            "example": {
                "url": "https://example.com/webhook",
                "registries": ["npm", "pypi"],
            }
        }
    }
