"""
Cargo (crates.io) registry adapter.
"""
from typing import List, Optional

import httpx

from src.core.config import settings
from src.core.logging import get_logger
from src.models.registry import RegistryChange, RegistryType
from src.services.adapters.base import RegistryAdapter

logger = get_logger(__name__)


class CargoAdapter(RegistryAdapter):
    """Adapter for crates.io using the API."""
    
    def __init__(self) -> None:
        """Initialize Cargo adapter."""
        super().__init__(RegistryType.CARGO)
        self.api_url = settings.cargo_api_url
    
    async def fetch_changes(self, limit: int = 100) -> List[RegistryChange]:
        """
        Fetch recent crates from crates.io.
        
        Args:
            limit: Maximum number of changes to fetch
            
        Returns:
            List of RegistryChange objects
        """
        changes: List[RegistryChange] = []
        
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                # Set User-Agent as required by crates.io
                headers = {
                    "User-Agent": "multi-registry-monitor (github.com/yourrepo)"
                }
                
                params = {
                    "per_page": min(limit, 100),
                    "sort": "recent-updates",
                }
                
                response = await client.get(
                    self.api_url, params=params, headers=headers
                )
                response.raise_for_status()
                
                data = response.json()
                crates = data.get("crates", [])
                
                for crate in crates:
                    package_name = crate.get("name", "")
                    version = crate.get("newest_version", "")
                    description = crate.get("description")
                    updated_at = crate.get("updated_at")
                    
                    if not package_name or not version:
                        continue
                    
                    # Filter by last timestamp
                    if self.last_timestamp and updated_at:
                        if updated_at <= self.last_timestamp:
                            continue
                    
                    change = RegistryChange(
                        registry=RegistryType.CARGO,
                        package_name=package_name,
                        version=version,
                        description=description,
                        timestamp=updated_at,
                    )
                    changes.append(change)
                
                # Update last timestamp
                if changes:
                    self.last_timestamp = changes[0].timestamp
                
        except Exception as e:
            logger.error(f"Error fetching crates.io changes: {e}")
        
        return changes
    
    async def get_package_info(
        self, package_name: str, version: Optional[str] = None
    ) -> dict:
        """
        Get crate information from crates.io.
        
        Args:
            package_name: Name of the crate
            version: Specific version (optional)
            
        Returns:
            Package information dictionary
        """
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                headers = {
                    "User-Agent": "multi-registry-monitor (github.com/yourrepo)"
                }
                
                if version:
                    url = f"{self.api_url}/{package_name}/{version}"
                else:
                    url = f"{self.api_url}/{package_name}"
                
                response = await client.get(url, headers=headers)
                response.raise_for_status()
                
                return response.json()
                
        except Exception as e:
            logger.error(f"Error fetching Cargo package info: {e}")
            return {}
