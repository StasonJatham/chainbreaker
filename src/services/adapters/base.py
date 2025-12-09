"""
Base registry adapter protocol.
"""
from abc import ABC, abstractmethod
from typing import List, Optional

from src.models.registry import RegistryChange, RegistryType


class RegistryAdapter(ABC):
    """Abstract base class for registry adapters."""
    
    def __init__(self, registry_type: RegistryType) -> None:
        """
        Initialize the adapter.
        
        Args:
            registry_type: The type of registry this adapter handles
        """
        self.registry_type = registry_type
        self.last_sequence: Optional[str] = None
        self.last_timestamp: Optional[str] = None
    
    @abstractmethod
    async def fetch_changes(self, limit: int = 100) -> List[RegistryChange]:
        """
        Fetch recent changes from the registry.
        
        Args:
            limit: Maximum number of changes to fetch
            
        Returns:
            List of RegistryChange objects
        """
        pass
    
    @abstractmethod
    async def get_package_info(
        self, package_name: str, version: Optional[str] = None
    ) -> dict:
        """
        Get detailed information about a package.
        
        Args:
            package_name: Name of the package
            version: Specific version (optional)
            
        Returns:
            Package information dictionary
        """
        pass
    
    def reset_state(self) -> None:
        """Reset the adapter's tracking state."""
        self.last_sequence = None
        self.last_timestamp = None
