"""
FastAPI application factory and configuration.
"""
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from src.api.routes import health, scans, status, webhooks, websocket
from src.core.config import settings
from src.core.logging import get_logger
from src.services.polling import MultiRegistryPollingService

logger = get_logger(__name__)

# Global service instance
polling_service: MultiRegistryPollingService


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator:
    """Manage application lifespan."""
    global polling_service
    
    # Startup
    logger.info("Starting application...")
    polling_service = MultiRegistryPollingService()
    await polling_service.start()
    
    yield
    
    # Shutdown
    logger.info("Shutting down application...")
    await polling_service.stop()


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    app = FastAPI(
        title=settings.app_name,
        description=(
            "Monitor npm, PyPI, Go, Maven, and Cargo registries "
            "with YARA malware scanning"
        ),
        version=settings.app_version,
        lifespan=lifespan,
        debug=settings.debug,
    )

    # Configure CORS
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Include routers
    app.include_router(health.router, tags=["Health"])
    app.include_router(status.router, tags=["Status"])
    app.include_router(webhooks.router, prefix="/webhook", tags=["Webhooks"])
    app.include_router(scans.router, prefix="/scan", tags=["Scanning"])
    app.include_router(websocket.router, tags=["WebSocket"])

    return app


def get_polling_service() -> MultiRegistryPollingService:
    """Get the global polling service instance."""
    return polling_service
