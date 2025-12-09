"""
Application configuration with environment variable support.
"""
from pathlib import Path
from typing import List

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings with validation."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Registry Configuration
    enabled_registries: str = Field(
        default="npm,pypi,go,maven,cargo",
        description="Comma-separated list of enabled registries",
    )

    # Registry Endpoints
    npm_registry_url: str = Field(
        default="https://replicate.npmjs.com/registry/_changes",
        description="npm CouchDB changes feed URL",
    )
    pypi_rss_url: str = Field(
        default="https://pypi.org/rss/updates.xml",
        description="PyPI RSS feed URL",
    )
    go_index_url: str = Field(
        default="https://index.golang.org/index",
        description="Go modules index URL",
    )
    maven_search_url: str = Field(
        default="https://search.maven.org/solrsearch/select",
        description="Maven Central search API URL",
    )
    cargo_api_url: str = Field(
        default="https://crates.io/api/v1/crates",
        description="crates.io API URL",
    )

    # Polling Intervals (seconds)
    npm_poll_interval: int = Field(default=5, ge=1, le=3600)
    pypi_poll_interval: int = Field(default=60, ge=1, le=3600)
    go_poll_interval: int = Field(default=30, ge=1, le=3600)
    maven_poll_interval: int = Field(default=120, ge=1, le=3600)
    cargo_poll_interval: int = Field(default=60, ge=1, le=3600)

    # Security & Scanning
    enable_auto_scan: bool = Field(
        default=False,
        description="Automatically scan new packages",
    )
    enable_yara_scanning: bool = Field(
        default=True,
        description="Enable YARA malware scanning",
    )
    download_dir: Path = Field(
        default=Path("/tmp/package_monitor"),
        description="Directory for downloaded packages",
    )
    max_download_size_mb: int = Field(
        default=100,
        ge=1,
        le=1000,
        description="Maximum package download size in MB",
    )
    max_scan_file_size_mb: int = Field(
        default=10,
        ge=1,
        le=100,
        description="Maximum file size to scan in MB",
    )
    auto_cleanup_downloads: bool = Field(
        default=True,
        description="Automatically cleanup downloaded files after scanning",
    )
    yara_rules_dir: Path = Field(
        default=Path("yara_rules"),
        description="Directory containing YARA rules",
    )

    # Server Configuration
    host: str = Field(default="0.0.0.0", description="Server host")
    port: int = Field(default=8000, ge=1, le=65535, description="Server port")
    log_level: str = Field(
        default="INFO",
        description="Logging level",
        pattern="^(DEBUG|INFO|WARNING|ERROR|CRITICAL)$",
    )
    cors_origins: List[str] = Field(
        default=["*"],
        description="CORS allowed origins",
    )

    # Application Metadata
    app_name: str = Field(
        default="Multi-Registry Package Monitor",
        description="Application name",
    )
    app_version: str = Field(default="2.0.0", description="Application version")
    debug: bool = Field(default=False, description="Debug mode")

    @field_validator("download_dir", "yara_rules_dir")
    @classmethod
    def ensure_path_exists(cls, v: Path) -> Path:
        """Ensure directory paths exist."""
        v.mkdir(parents=True, exist_ok=True)
        return v

    def get_enabled_registries(self) -> List[str]:
        """Parse and return list of enabled registries."""
        if isinstance(self.enabled_registries, str):
            return [
                r.strip().lower()
                for r in self.enabled_registries.split(",")
                if r.strip()
            ]
        return self.enabled_registries


# Global settings instance
settings = Settings()
