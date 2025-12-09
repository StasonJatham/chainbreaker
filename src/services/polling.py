"""
Multi-registry polling service.
"""
import asyncio
import hashlib
from typing import Dict, List, Optional, Set

import httpx
from fastapi import WebSocket

from src.core.config import settings
from src.core.logging import get_logger
from src.models.registry import RegistryChange, RegistryType, WebhookSubscription
from src.schemas.api import RegistryStatusDetail, StatusResponse
from src.services.adapters import (
    CargoAdapter,
    GoAdapter,
    MavenAdapter,
    NpmAdapter,
    PyPIAdapter,
    RegistryAdapter,
)
from src.services.downloader import PackageDownloader
from src.services.scanner import YARA_AVAILABLE, YaraScanner

logger = get_logger(__name__)


class MultiRegistryPollingService:
    """Service to poll multiple package registries for changes."""
    
    def __init__(self) -> None:
        """Initialize the multi-registry polling service."""
        self.adapters: Dict[str, RegistryAdapter] = {}
        self.polling_intervals: Dict[str, int] = {}
        self.polling_tasks: Dict[str, asyncio.Task] = {}
        self.is_running = False
        
        # WebSocket and webhook management
        self.websocket_connections: Set[WebSocket] = set()
        self.webhook_subscriptions: List[WebhookSubscription] = []
        
        # Initialize services
        self.downloader = PackageDownloader()
        self.scanner: Optional[YaraScanner] = None
        
        if YARA_AVAILABLE and settings.enable_yara_scanning:
            try:
                self.scanner = YaraScanner()
                logger.info("YARA scanner initialized")
            except Exception as e:
                logger.error(f"Failed to initialize YARA scanner: {e}")
                self.scanner = None
        
        # Initialize adapters
        self._initialize_adapters()
    
    def _initialize_adapters(self) -> None:
        """Initialize registry adapters based on configuration."""
        enabled = settings.get_enabled_registries()
        
        adapter_configs = {
            RegistryType.NPM: (NpmAdapter, settings.npm_polling_interval),
            RegistryType.PYPI: (PyPIAdapter, settings.pypi_polling_interval),
            RegistryType.GO: (GoAdapter, settings.go_polling_interval),
            RegistryType.MAVEN: (MavenAdapter, settings.maven_polling_interval),
            RegistryType.CARGO: (CargoAdapter, settings.cargo_polling_interval),
        }
        
        for registry_type in enabled:
            if registry_type in adapter_configs:
                adapter_class, interval = adapter_configs[registry_type]
                self.adapters[registry_type.value] = adapter_class()
                self.polling_intervals[registry_type.value] = interval
                logger.info(
                    f"Initialized {registry_type.value} adapter "
                    f"(interval: {interval}s)"
                )
    
    async def start(self) -> None:
        """Start all polling services."""
        self.is_running = True
        logger.info(
            f"Starting multi-registry polling service for: "
            f"{', '.join(self.adapters.keys())}"
        )
        
        # Start a polling task for each adapter
        for registry_name, adapter in self.adapters.items():
            interval = self.polling_intervals[registry_name]
            task = asyncio.create_task(
                self._poll_registry(registry_name, adapter, interval)
            )
            self.polling_tasks[registry_name] = task
    
    async def stop(self) -> None:
        """Stop all polling services."""
        self.is_running = False
        logger.info("Stopping all registry polling services...")
        
        # Cancel all tasks
        for task in self.polling_tasks.values():
            task.cancel()
        
        # Wait for cancellation
        await asyncio.gather(*self.polling_tasks.values(), return_exceptions=True)
        self.polling_tasks.clear()
    
    async def _poll_registry(
        self, registry_name: str, adapter: RegistryAdapter, interval: int
    ) -> None:
        """
        Poll a single registry continuously.
        
        Args:
            registry_name: Name of the registry
            adapter: Registry adapter instance
            interval: Polling interval in seconds
        """
        while self.is_running:
            try:
                changes = await adapter.fetch_changes()
                
                # Broadcast changes
                for change in changes:
                    await self._broadcast_change(change)
                    
                    # Auto-scan if enabled
                    if self._should_auto_scan(change):
                        asyncio.create_task(self._auto_scan_package(change))
                
                if changes:
                    logger.info(
                        f"{registry_name}: Processed {len(changes)} changes"
                    )
                
                await asyncio.sleep(interval)
                
            except Exception as e:
                logger.error(f"Error polling {registry_name}: {e}")
                await asyncio.sleep(interval)
    
    def _should_auto_scan(self, change: RegistryChange) -> bool:
        """Check if package should be auto-scanned."""
        if not settings.enable_auto_scan or not self.scanner:
            return False
        
        if not settings.auto_scan_registries:
            return True
        
        return change.registry in settings.auto_scan_registries
    
    async def _auto_scan_package(self, change: RegistryChange) -> None:
        """
        Automatically scan a new package.
        
        Args:
            change: Registry change event
        """
        try:
            scan_id = self.generate_scan_id(
                change.registry, change.package_name, change.version
            )
            
            # Check if already scanned
            if self.scanner and self.scanner.get_scan_result(scan_id):
                return
            
            logger.info(f"Auto-scanning {change.package_name}@{change.version}")
            
            await self.download_and_scan(
                scan_id=scan_id,
                registry=change.registry,
                package_name=change.package_name,
                version=change.version,
                auto_cleanup=True,
            )
            
        except Exception as e:
            logger.error(f"Error in auto-scan: {e}")
    
    async def download_and_scan(
        self,
        scan_id: str,
        registry: RegistryType,
        package_name: str,
        version: str,
        auto_cleanup: bool = True,
    ) -> None:
        """
        Download and scan a package.
        
        Args:
            scan_id: Unique scan identifier
            registry: Registry type
            package_name: Package name
            version: Package version
            auto_cleanup: Whether to cleanup downloaded files
        """
        if not self.scanner:
            logger.warning("Scanner not available")
            return
        
        # Download
        download_result = await self.downloader.download_and_extract(
            registry=registry,
            package_name=package_name,
            version=version,
        )
        
        if not download_result.success:
            logger.error(f"Download failed: {download_result.error}")
            return
        
        try:
            # Scan
            scan_result = await self.scanner.scan_directory(
                directory=download_result.extracted_path,
                scan_id=scan_id,
            )
            
            # Log and broadcast if threats found
            if not scan_result.is_clean:
                logger.warning(
                    f"🚨 THREATS DETECTED: {package_name}@{version} "
                    f"({len(scan_result.matches)} matches, "
                    f"severity: {scan_result.max_severity})"
                )
                
                # Broadcast scan alert to WebSockets
                alert = {
                    "type": "scan_alert",
                    "scan_id": scan_id,
                    "registry": registry.value,
                    "package_name": package_name,
                    "version": version,
                    "matches_count": scan_result.matches_count,
                    "max_severity": scan_result.max_severity.value,
                    "scanned_at": scan_result.scanned_at.isoformat(),
                }
                await self._broadcast_to_websockets(alert)
            
        finally:
            # Cleanup
            if auto_cleanup and settings.cleanup_downloads:
                PackageDownloader.cleanup_download(download_result)
    
    @staticmethod
    def generate_scan_id(
        registry: RegistryType, package_name: str, version: str
    ) -> str:
        """Generate a unique scan ID."""
        scan_data = f"{registry.value}:{package_name}:{version}"
        return hashlib.sha256(scan_data.encode()).hexdigest()[:16]
    
    async def _broadcast_change(self, change: RegistryChange) -> None:
        """
        Broadcast change to WebSockets and webhooks.
        
        Args:
            change: Registry change event
        """
        # WebSocket broadcast
        await self._broadcast_to_websockets(change.model_dump(mode="json"))
        
        # Webhook delivery
        await self._send_to_webhooks(change)
    
    async def _broadcast_to_websockets(self, message: dict) -> None:
        """
        Broadcast message to all connected WebSocket clients.
        
        Args:
            message: Message to broadcast
        """
        if not self.websocket_connections:
            return
        
        disconnected = set()
        for websocket in self.websocket_connections:
            try:
                await websocket.send_json(message)
            except Exception as e:
                logger.debug(f"Error sending to WebSocket: {e}")
                disconnected.add(websocket)
        
        # Remove disconnected clients
        self.websocket_connections -= disconnected
    
    async def _send_to_webhooks(self, change: RegistryChange) -> None:
        """
        Send change to webhook subscribers.
        
        Args:
            change: Registry change event
        """
        if not self.webhook_subscriptions:
            return
        
        async with httpx.AsyncClient(timeout=10.0) as client:
            for subscription in self.webhook_subscriptions:
                # Filter by registry if subscription has registry filter
                if subscription.registries:
                    if change.registry not in subscription.registries:
                        continue
                
                try:
                    await client.post(
                        str(subscription.url),
                        json=change.model_dump(mode="json"),
                        headers={"Content-Type": "application/json"},
                    )
                    logger.debug(f"Sent webhook to {subscription.url}")
                except Exception as e:
                    logger.error(
                        f"Error sending webhook to {subscription.url}: {e}"
                    )
    
    # WebSocket management
    
    def add_websocket(self, websocket: WebSocket) -> None:
        """Add a WebSocket connection."""
        self.websocket_connections.add(websocket)
        logger.info(
            f"WebSocket connected. Total: {len(self.websocket_connections)}"
        )
    
    def remove_websocket(self, websocket: WebSocket) -> None:
        """Remove a WebSocket connection."""
        self.websocket_connections.discard(websocket)
        logger.info(
            f"WebSocket disconnected. Total: {len(self.websocket_connections)}"
        )
    
    # Webhook management
    
    def add_webhook_subscription(
        self, subscription: WebhookSubscription
    ) -> bool:
        """
        Add a webhook subscription.
        
        Args:
            subscription: Webhook subscription to add
            
        Returns:
            True if added, False if already exists
        """
        for sub in self.webhook_subscriptions:
            if sub.url == subscription.url:
                return False
        
        self.webhook_subscriptions.append(subscription)
        logger.info(f"Webhook subscription added: {subscription.url}")
        return True
    
    def remove_webhook_subscription(self, url: str) -> bool:
        """
        Remove a webhook subscription.
        
        Args:
            url: Webhook URL to remove
            
        Returns:
            True if removed, False if not found
        """
        initial_count = len(self.webhook_subscriptions)
        self.webhook_subscriptions = [
            sub for sub in self.webhook_subscriptions
            if str(sub.url) != url
        ]
        removed = len(self.webhook_subscriptions) < initial_count
        if removed:
            logger.info(f"Webhook subscription removed: {url}")
        return removed
    
    # Status
    
    def get_status(self) -> StatusResponse:
        """
        Get service status and metrics.
        
        Returns:
            StatusResponse with current service state
        """
        registries = {}
        
        for registry_name, adapter in self.adapters.items():
            registries[registry_name] = RegistryStatusDetail(
                interval=self.polling_intervals[registry_name],
                last_sequence=adapter.last_sequence,
                last_timestamp=adapter.last_timestamp,
            )
        
        return StatusResponse(
            is_running=self.is_running,
            enabled_registries=list(self.adapters.keys()),
            websocket_connections=len(self.websocket_connections),
            webhook_subscriptions=len(self.webhook_subscriptions),
            registries=registries,
        )
