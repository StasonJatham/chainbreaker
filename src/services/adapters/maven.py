"""
Maven Central registry adapter.
"""
from typing import List, Optional

import httpx

from src.core.config import settings
from src.core.logging import get_logger
from src.models.registry import RegistryChange, RegistryType
from src.services.adapters.base import RegistryAdapter

logger = get_logger(__name__)


class MavenAdapter(RegistryAdapter):
    """Adapter for Maven Central using Solr search API."""
    
    def __init__(self) -> None:
        """Initialize Maven Central adapter."""
        super().__init__(RegistryType.MAVEN)
        self.search_url = settings.maven_search_url
    
    async def fetch_changes(self, limit: int = 100) -> List[RegistryChange]:
        """
        Fetch recent artifacts from Maven Central.
        
        Args:
            limit: Maximum number of changes to fetch
            
        Returns:
            List of RegistryChange objects
        """
        changes: List[RegistryChange] = []
        
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                params = {
                    "q": "*:*",
                    "rows": limit,
                    "wt": "json",
                    "sort": "timestamp desc",
                }
                
                response = await client.get(self.search_url, params=params)
                response.raise_for_status()
                
                data = response.json()
                docs = data.get("response", {}).get("docs", [])
                
                for doc in docs:
                    group_id = doc.get("g", "")
                    artifact_id = doc.get("a", "")
                    version = doc.get("v", "")
                    timestamp = doc.get("timestamp")
                    
                    if not all([group_id, artifact_id, version]):
                        continue
                    
                    # Maven package name format: groupId:artifactId
                    package_name = f"{group_id}:{artifact_id}"
                    
                    # Convert timestamp (milliseconds) to ISO format
                    timestamp_str = None
                    if timestamp:
                        from datetime import datetime
                        dt = datetime.fromtimestamp(timestamp / 1000)
                        timestamp_str = dt.isoformat()
                    
                    # Filter by last timestamp
                    if self.last_timestamp and timestamp_str:
                        if timestamp_str <= self.last_timestamp:
                            continue
                    
                    change = RegistryChange(
                        registry=RegistryType.MAVEN,
                        package_name=package_name,
                        version=version,
                        timestamp=timestamp_str,
                    )
                    changes.append(change)
                
                # Update last timestamp
                if changes:
                    self.last_timestamp = changes[0].timestamp
                
        except Exception as e:
            logger.error(f"Error fetching Maven Central changes: {e}")
        
        return changes
    
    async def get_package_info(
        self, package_name: str, version: Optional[str] = None
    ) -> dict:
        """
        Get artifact information from Maven Central.
        
        Args:
            package_name: Maven coordinate (groupId:artifactId)
            version: Specific version (optional)
            
        Returns:
            Package information dictionary
        """
        try:
            # Parse package_name (groupId:artifactId)
            parts = package_name.split(":", 1)
            if len(parts) != 2:
                return {}
            
            group_id, artifact_id = parts
            
            async with httpx.AsyncClient(timeout=30.0) as client:
                params = {
                    "q": f"g:{group_id} AND a:{artifact_id}",
                    "wt": "json",
                    "rows": 1,
                }
                
                if version:
                    params["q"] += f" AND v:{version}"
                
                response = await client.get(self.search_url, params=params)
                response.raise_for_status()
                
                data = response.json()
                docs = data.get("response", {}).get("docs", [])
                
                return docs[0] if docs else {}
                
        except Exception as e:
            logger.error(f"Error fetching Maven package info: {e}")
            return {}
