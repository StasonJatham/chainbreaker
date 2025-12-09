"""
Registry adapter services.
"""
from src.services.adapters.base import RegistryAdapter
from src.services.adapters.cargo import CargoAdapter
from src.services.adapters.go import GoAdapter
from src.services.adapters.maven import MavenAdapter
from src.services.adapters.npm import NpmAdapter
from src.services.adapters.pypi import PyPIAdapter

__all__ = [
    "RegistryAdapter",
    "NpmAdapter",
    "PyPIAdapter",
    "GoAdapter",
    "MavenAdapter",
    "CargoAdapter",
]
