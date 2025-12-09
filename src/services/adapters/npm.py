"""
npm registry adapter.
"""
from typing import List, Optional

import httpx

from src.core.config import settings
from src.core.logging import get_logger
from src.models.registry import RegistryChange, RegistryType
from src.services.adapters.base import RegistryAdapter

logger = get_logger(__name__)


class NpmAdapter(RegistryAdapter):
    """Adapter for npm registry using CouchDB _changes feed."""
    
    def __init__(self) -> None:
        """Initialize npm adapter."""
        super().__init__(RegistryType.NPM)
        self.registry_url = settings.npm_registry_url
        self.changes_endpoint = settings.npm_changes_endpoint
        self.last_seq: Optional[int] = None
    
    async def fetch_changes(self, limit: int = 100) -> List[RegistryChange]:
        """
        Fetch changes from npm registry using CouchDB _changes feed.
        
        Args:
            limit: Maximum number of changes to fetch
            
        Returns:
            List of RegistryChange objects
        """
        changes: List[RegistryChange] = []
        
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                params = {
                    "include_docs": "true",
                    "limit": limit,
                }
                
                if self.last_seq is not None:
                    params["since"] = self.last_seq
                
                url = f"{self.registry_url}{self.changes_endpoint}"
                response = await client.get(url, params=params)
                response.raise_for_status()
                
                data = response.json()
                
                for result in data.get("results", []):
                    if "doc" not in result:
                        continue
                    
                    doc = result["doc"]
                    package_name = doc.get("name", "")
                    
                    # Get latest version
                    dist_tags = doc.get("dist-tags", {})
                    latest_version = dist_tags.get("latest", "")
                    
                    if not package_name or not latest_version:
                        continue
                    
                    # Get version-specific info
                    versions = doc.get("versions", {})
                    version_info = versions.get(latest_version, {})
                    
                    change = RegistryChange(
                        registry=RegistryType.NPM,
                        package_name=package_name,
                        version=latest_version,
                        author=version_info.get("author", {}).get("name"),
                        description=doc.get("description"),
                        timestamp=doc.get("time", {}).get(latest_version),
                        sequence=str(result.get("seq", "")),
                    )
                    changes.append(change)
                
                # Update last sequence
                if "last_seq" in data:
                    self.last_seq = data["last_seq"]
                    self.last_sequence = str(self.last_seq)
                
        except Exception as e:
            logger.error(f"Error fetching npm changes: {e}")
        
        return changes
    
    async def get_package_info(
        self, package_name: str, version: Optional[str] = None
    ) -> dict:
        """
        Get package information from npm registry.
        
        Args:
            package_name: Name of the npm package
            version: Specific version (optional)
            
        Returns:
            Package information dictionary
        """
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                url = f"{self.registry_url}/{package_name}"
                response = await client.get(url)
                response.raise_for_status()
                
                data = response.json()
                
                if version:
                    versions = data.get("versions", {})
                    return versions.get(version, {})
                
                return data
                
        except Exception as e:
            logger.error(f"Error fetching npm package info: {e}")
            return {}
