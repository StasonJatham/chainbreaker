"""
Go modules registry adapter.
"""
from typing import List, Optional

import httpx

from src.core.config import settings
from src.core.logging import get_logger
from src.models.registry import RegistryChange, RegistryType
from src.services.adapters.base import RegistryAdapter

logger = get_logger(__name__)


class GoAdapter(RegistryAdapter):
    """Adapter for Go modules using index.golang.org."""
    
    def __init__(self) -> None:
        """Initialize Go modules adapter."""
        super().__init__(RegistryType.GO)
        self.index_url = settings.go_index_url
    
    async def fetch_changes(self, limit: int = 100) -> List[RegistryChange]:
        """
        Fetch changes from Go modules index.
        
        Args:
            limit: Maximum number of changes to fetch
            
        Returns:
            List of RegistryChange objects
        """
        changes: List[RegistryChange] = []
        
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                params = {}
                if self.last_timestamp:
                    params["since"] = self.last_timestamp
                
                response = await client.get(self.index_url, params=params)
                response.raise_for_status()
                
                lines = response.text.strip().split("\n")[:limit]
                
                for line in lines:
                    parts = line.split(" ")
                    if len(parts) < 3:
                        continue
                    
                    timestamp, package_path, version = parts[0], parts[1], parts[2]
                    
                    change = RegistryChange(
                        registry=RegistryType.GO,
                        package_name=package_path,
                        version=version,
                        timestamp=timestamp,
                    )
                    changes.append(change)
                
                # Update last timestamp
                if changes:
                    self.last_timestamp = changes[-1].timestamp
                
        except Exception as e:
            logger.error(f"Error fetching Go modules changes: {e}")
        
        return changes
    
    async def get_package_info(
        self, package_name: str, version: Optional[str] = None
    ) -> dict:
        """
        Get package information from Go modules proxy.
        
        Args:
            package_name: Go module path
            version: Specific version (optional)
            
        Returns:
            Package information dictionary
        """
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                # Use Go proxy for package info
                proxy_url = "https://proxy.golang.org"
                
                if version:
                    url = f"{proxy_url}/{package_name}/@v/{version}.info"
                else:
                    url = f"{proxy_url}/{package_name}/@latest"
                
                response = await client.get(url)
                response.raise_for_status()
                
                return response.json()
                
        except Exception as e:
            logger.error(f"Error fetching Go package info: {e}")
            return {}
