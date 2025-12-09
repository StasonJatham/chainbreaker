"""
Package download service with security controls.
"""
import hashlib
import shutil
import tarfile
import tempfile
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Optional

import httpx

from src.core.config import settings
from src.core.logging import get_logger
from src.models.registry import RegistryType
from src.models.scan import DownloadResult

logger = get_logger(__name__)


class PackageDownloader:
    """Secure package downloader with registry-specific implementations."""

    def __init__(
        self,
        download_dir: Optional[Path] = None,
        max_file_size_mb: int = 100,
        timeout_seconds: int = 300,
    ) -> None:
        """Initialize the downloader."""
        self.download_dir = download_dir or settings.download_dir
        self.max_file_size = max_file_size_mb * 1024 * 1024
        self.timeout = timeout_seconds
        self.download_dir.mkdir(parents=True, exist_ok=True)

    async def download_package(
        self,
        registry: RegistryType,
        package_name: str,
        version: str,
    ) -> DownloadResult:
        """Download a package from the specified registry."""
        logger.info(f"Downloading {registry.value} package: {package_name}@{version}")

        try:
            if registry == RegistryType.NPM:
                return await self._download_npm(package_name, version)
            elif registry == RegistryType.PYPI:
                return await self._download_pypi(package_name, version)
            elif registry == RegistryType.GO:
                return await self._download_go(package_name, version)
            elif registry == RegistryType.MAVEN:
                return await self._download_maven(package_name, version)
            elif registry == RegistryType.CARGO:
                return await self._download_cargo(package_name, version)
            else:
                return self._create_error_result(
                    registry, package_name, version,
                    f"Unsupported registry: {registry}"
                )
        except Exception as e:
            logger.error(f"Error downloading {package_name}@{version}: {e}")
            return self._create_error_result(
                registry, package_name, version, str(e)
            )

    async def _download_npm(
        self, package_name: str, version: str
    ) -> DownloadResult:
        """Download npm package."""
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                metadata_url = f"https://registry.npmjs.org/{package_name}"
                response = await client.get(metadata_url)
                response.raise_for_status()
                metadata = response.json()

                version_data = metadata.get("versions", {}).get(version)
                if not version_data:
                    return self._create_error_result(
                        RegistryType.NPM, package_name, version,
                        f"Version {version} not found"
                    )

                tarball_url = version_data.get("dist", {}).get("tarball")
                if not tarball_url:
                    return self._create_error_result(
                        RegistryType.NPM, package_name, version,
                        "Tarball URL not found"
                    )

                return await self._download_and_extract(
                    url=tarball_url,
                    registry=RegistryType.NPM,
                    package_name=package_name,
                    version=version,
                    file_extension=".tgz",
                )
        except Exception as e:
            return self._create_error_result(
                RegistryType.NPM, package_name, version, str(e)
            )

    async def _download_pypi(
        self, package_name: str, version: str
    ) -> DownloadResult:
        """Download PyPI package."""
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                metadata_url = f"https://pypi.org/pypi/{package_name}/{version}/json"
                response = await client.get(metadata_url)
                response.raise_for_status()
                metadata = response.json()

                urls = metadata.get("urls", [])
                download_url = None

                # Prefer source distribution
                for url_info in urls:
                    if url_info.get("packagetype") == "sdist":
                        download_url = url_info.get("url")
                        break

                # Fall back to wheel
                if not download_url:
                    for url_info in urls:
                        if url_info.get("packagetype") == "bdist_wheel":
                            download_url = url_info.get("url")
                            break

                if not download_url:
                    return self._create_error_result(
                        RegistryType.PYPI, package_name, version,
                        "No downloadable files found"
                    )

                file_ext = ".tar.gz" if "tar.gz" in download_url else ".whl"
                return await self._download_and_extract(
                    url=download_url,
                    registry=RegistryType.PYPI,
                    package_name=package_name,
                    version=version,
                    file_extension=file_ext,
                )
        except Exception as e:
            return self._create_error_result(
                RegistryType.PYPI, package_name, version, str(e)
            )

    async def _download_go(
        self, package_name: str, version: str
    ) -> DownloadResult:
        """Download Go module."""
        try:
            module_path = package_name.replace("/", "%2F")
            version_safe = version.replace("+", "%2B")
            download_url = (
                f"https://proxy.golang.org/{module_path}/@v/{version_safe}.zip"
            )

            return await self._download_and_extract(
                url=download_url,
                registry=RegistryType.GO,
                package_name=package_name,
                version=version,
                file_extension=".zip",
            )
        except Exception as e:
            return self._create_error_result(
                RegistryType.GO, package_name, version, str(e)
            )

    async def _download_maven(
        self, package_name: str, version: str
    ) -> DownloadResult:
        """Download Maven artifact."""
        try:
            parts = package_name.split(":")
            if len(parts) != 2:
                return self._create_error_result(
                    RegistryType.MAVEN, package_name, version,
                    "Invalid Maven package name format (expected group:artifact)"
                )

            group_id, artifact_id = parts
            group_path = group_id.replace(".", "/")
            base_url = "https://repo1.maven.org/maven2"
            download_url = (
                f"{base_url}/{group_path}/{artifact_id}/{version}/"
                f"{artifact_id}-{version}.jar"
            )

            return await self._download_and_extract(
                url=download_url,
                registry=RegistryType.MAVEN,
                package_name=package_name,
                version=version,
                file_extension=".jar",
            )
        except Exception as e:
            return self._create_error_result(
                RegistryType.MAVEN, package_name, version, str(e)
            )

    async def _download_cargo(
        self, package_name: str, version: str
    ) -> DownloadResult:
        """Download Cargo crate."""
        try:
            download_url = (
                f"https://crates.io/api/v1/crates/{package_name}/{version}/download"
            )

            return await self._download_and_extract(
                url=download_url,
                registry=RegistryType.CARGO,
                package_name=package_name,
                version=version,
                file_extension=".crate",
            )
        except Exception as e:
            return self._create_error_result(
                RegistryType.CARGO, package_name, version, str(e)
            )

    async def _download_and_extract(
        self,
        url: str,
        registry: RegistryType,
        package_name: str,
        version: str,
        file_extension: str,
    ) -> DownloadResult:
        """Download and extract package archive with security checks."""
        download_path: Optional[Path] = None
        extracted_path: Optional[Path] = None

        try:
            # Create safe filename
            safe_name = package_name.replace("/", "_").replace(":", "_")
            filename = f"{safe_name}-{version}{file_extension}"
            download_path = self.download_dir / filename

            # Download with size limit
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                async with client.stream("GET", url) as response:
                    response.raise_for_status()

                    # Check content length
                    content_length = response.headers.get("content-length")
                    if content_length and int(content_length) > self.max_file_size:
                        return self._create_error_result(
                            registry, package_name, version,
                            f"File too large: {int(content_length)} bytes "
                            f"(max: {self.max_file_size})"
                        )

                    # Download with streaming
                    total_size = 0
                    with open(download_path, "wb") as f:
                        async for chunk in response.aiter_bytes(chunk_size=8192):
                            total_size += len(chunk)
                            if total_size > self.max_file_size:
                                download_path.unlink()
                                return self._create_error_result(
                                    registry, package_name, version,
                                    f"File too large: exceeded {self.max_file_size} bytes"
                                )
                            f.write(chunk)

            logger.info(f"Downloaded {filename} ({total_size} bytes)")

            # Extract archive
            extracted_path = self.download_dir / f"{safe_name}-{version}_extracted"
            extracted_path.mkdir(exist_ok=True)

            if file_extension in [".tgz", ".tar.gz", ".crate"]:
                self._extract_tarball(download_path, extracted_path)
            elif file_extension in [".zip", ".whl", ".jar"]:
                self._extract_zip(download_path, extracted_path)

            logger.info(f"Extracted to {extracted_path}")

            return DownloadResult(
                success=True,
                registry=registry,
                package_name=package_name,
                version=version,
                download_id=self._generate_download_id(registry, package_name, version),
                download_path=download_path,
                extracted_path=extracted_path,
                metadata={
                    "download_url": url,
                    "file_size": total_size,
                    "file_extension": file_extension,
                },
                timestamp=datetime.utcnow(),
            )

        except Exception as e:
            # Cleanup on error
            if download_path and download_path.exists():
                download_path.unlink()
            if extracted_path and extracted_path.exists():
                shutil.rmtree(extracted_path)

            return self._create_error_result(
                registry, package_name, version, str(e)
            )

    def _extract_tarball(self, archive_path: Path, extract_to: Path) -> None:
        """Extract tarball with security checks."""
        with tarfile.open(archive_path, "r:gz") as tar:
            for member in tar.getmembers():
                if member.name.startswith("/") or ".." in member.name:
                    raise ValueError("Archive contains unsafe paths")
            tar.extractall(extract_to)

    def _extract_zip(self, archive_path: Path, extract_to: Path) -> None:
        """Extract ZIP file with security checks."""
        with zipfile.ZipFile(archive_path, "r") as zip_file:
            for name in zip_file.namelist():
                if name.startswith("/") or ".." in name:
                    raise ValueError("Archive contains unsafe paths")
            zip_file.extractall(extract_to)

    def _generate_download_id(
        self, registry: RegistryType, package_name: str, version: str
    ) -> str:
        """Generate unique download ID."""
        data = f"{registry.value}:{package_name}:{version}:{datetime.utcnow().isoformat()}"
        return hashlib.sha256(data.encode()).hexdigest()[:16]

    def _create_error_result(
        self,
        registry: RegistryType,
        package_name: str,
        version: str,
        error: str,
    ) -> DownloadResult:
        """Create an error download result."""
        return DownloadResult(
            success=False,
            registry=registry,
            package_name=package_name,
            version=version,
            download_id=self._generate_download_id(registry, package_name, version),
            error=error,
            timestamp=datetime.utcnow(),
        )

    @staticmethod
    def cleanup_download(result: DownloadResult) -> None:
        """Clean up downloaded files."""
        if result.download_path and result.download_path.exists():
            try:
                result.download_path.unlink()
                logger.info(f"Cleaned up download: {result.download_path}")
            except Exception as e:
                logger.error(f"Error cleaning up download: {e}")

        if result.extracted_path and result.extracted_path.exists():
            try:
                shutil.rmtree(result.extracted_path)
                logger.info(f"Cleaned up extracted files: {result.extracted_path}")
            except Exception as e:
                logger.error(f"Error cleaning up extracted files: {e}")
