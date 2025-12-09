"""
PyPI registry adapter.
"""
from datetime import datetime
from typing import List, Optional
from xml.etree import ElementTree as ET

import httpx

from src.core.config import settings
from src.core.logging import get_logger
from src.models.registry import RegistryChange, RegistryType
from src.services.adapters.base import RegistryAdapter

logger = get_logger(__name__)


class PyPIAdapter(RegistryAdapter):
    """Adapter for PyPI registry using RSS feed and JSON API."""
    
    def __init__(self) -> None:
        """Initialize PyPI adapter."""
        super().__init__(RegistryType.PYPI)
        self.rss_url = settings.pypi_rss_url
        self.json_api_url = settings.pypi_json_api_url
    
    async def fetch_changes(self, limit: int = 100) -> List[RegistryChange]:
        """
        Fetch changes from PyPI RSS feed.
        
        Args:
            limit: Maximum number of changes to fetch
            
        Returns:
            List of RegistryChange objects
        """
        changes: List[RegistryChange] = []
        
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.get(self.rss_url)
                response.raise_for_status()
                
                root = ET.fromstring(response.content)
                items = root.findall(".//item")[:limit]
                
                for item in items:
                    title = item.findtext("title", "")
                    link = item.findtext("link", "")
                    pub_date = item.findtext("pubDate", "")
                    description = item.findtext("description", "")
                    
                    # Parse title: "package_name version"
                    parts = title.split(" ", 1)
                    if len(parts) != 2:
                        continue
                    
                    package_name, version = parts
                    
                    # Convert pub_date to ISO format
                    timestamp = None
                    if pub_date:
                        try:
                            dt = datetime.strptime(
                                pub_date, "%a, %d %b %Y %H:%M:%S %Z"
                            )
                            timestamp = dt.isoformat()
                        except ValueError:
                            pass
                    
                    # Filter by last timestamp if available
                    if self.last_timestamp and timestamp:
                        if timestamp <= self.last_timestamp:
                            continue
                    
                    change = RegistryChange(
                        registry=RegistryType.PYPI,
                        package_name=package_name,
                        version=version,
                        description=description,
                        timestamp=timestamp,
                        url=link,
                    )
                    changes.append(change)
                
                # Update last timestamp
                if changes:
                    self.last_timestamp = changes[0].timestamp
                
        except Exception as e:
            logger.error(f"Error fetching PyPI changes: {e}")
        
        return changes
    
    async def get_package_info(
        self, package_name: str, version: Optional[str] = None
    ) -> dict:
        """
        Get package information from PyPI JSON API.
        
        Args:
            package_name: Name of the PyPI package
            version: Specific version (optional)
            
        Returns:
            Package information dictionary
        """
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                if version:
                    url = f"{self.json_api_url}/{package_name}/{version}/json"
                else:
                    url = f"{self.json_api_url}/{package_name}/json"
                
                response = await client.get(url)
                response.raise_for_status()
                
                return response.json()
                
        except Exception as e:
            logger.error(f"Error fetching PyPI package info: {e}")
            return {}
