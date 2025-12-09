"""
Models for package scanning and security analysis.
"""
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, Field

from src.models.registry import RegistryType


class ScanSeverity(str, Enum):
    """Severity levels for scan findings."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ScanMatch(BaseModel):
    """Represents a YARA rule match."""

    rule_name: str = Field(..., description="Name of matched YARA rule")
    namespace: str = Field(..., description="YARA rule namespace")
    tags: List[str] = Field(default_factory=list, description="Rule tags")
    severity: ScanSeverity = Field(..., description="Match severity")
    meta: Dict[str, Any] = Field(
        default_factory=dict,
        description="Rule metadata",
    )
    matched_strings: List[Dict[str, Any]] = Field(
        default_factory=list,
        description="Matched string instances",
    )

    model_config = {
        "json_schema_extra": {
            "example": {
                "rule_name": "Crypto_Miner_Indicators",
                "namespace": "namespace_0",
                "tags": ["mining", "suspicious"],
                "severity": "high",
                "meta": {"description": "Cryptocurrency mining code"},
                "matched_strings": [
                    {"offset": 1234, "identifier": "$stratum", "data": "stratum+tcp://"}
                ],
            }
        }
    }


class ScanResult(BaseModel):
    """Result of a package malware scan."""

    scan_id: str = Field(..., description="Unique scan identifier")
    registry: RegistryType = Field(..., description="Source registry")
    package_name: str = Field(..., description="Scanned package name")
    version: str = Field(..., description="Scanned package version")
    is_clean: bool = Field(..., description="No threats detected")
    scanned_files: int = Field(default=0, description="Number of files scanned")
    matches_count: int = Field(default=0, description="Number of rule matches")
    max_severity: Optional[ScanSeverity] = Field(
        None,
        description="Highest severity found",
    )
    matches: List[ScanMatch] = Field(
        default_factory=list,
        description="YARA rule matches",
    )
    errors: List[str] = Field(default_factory=list, description="Scan errors")
    scan_time_seconds: float = Field(..., description="Time taken to scan")
    timestamp: datetime = Field(
        default_factory=datetime.utcnow,
        description="Scan timestamp",
    )

    model_config = {
        "json_encoders": {datetime: lambda v: v.isoformat()},
        "json_schema_extra": {
            "example": {
                "scan_id": "a1b2c3d4e5f6g7h8",
                "registry": "npm",
                "package_name": "suspicious-package",
                "version": "1.0.0",
                "is_clean": False,
                "scanned_files": 42,
                "matches_count": 2,
                "max_severity": "high",
                "matches": [],
                "errors": [],
                "scan_time_seconds": 1.234,
                "timestamp": "2025-12-09T10:30:00",
            }
        },
    }


class DownloadResult(BaseModel):
    """Result of a package download operation."""

    success: bool = Field(..., description="Download succeeded")
    registry: RegistryType = Field(..., description="Source registry")
    package_name: str = Field(..., description="Package name")
    version: str = Field(..., description="Package version")
    download_id: str = Field(..., description="Unique download identifier")
    download_path: Optional[Path] = Field(None, description="Downloaded file path")
    extracted_path: Optional[Path] = Field(
        None,
        description="Extracted directory path",
    )
    error: Optional[str] = Field(None, description="Error message if failed")
    metadata: Dict[str, Any] = Field(
        default_factory=dict,
        description="Download metadata",
    )
    timestamp: datetime = Field(
        default_factory=datetime.utcnow,
        description="Download timestamp",
    )

    model_config = {
        "json_encoders": {datetime: lambda v: v.isoformat(), Path: str},
        "arbitrary_types_allowed": True,
    }
