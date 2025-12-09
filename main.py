"""
Main application entry point.
"""
import uvicorn

from src.api.app import create_app
from src.core.config import settings
from src.core.logging import setup_logging


def main() -> None:
    """Run the application."""
    setup_logging()
    
    app = create_app()
    
    uvicorn.run(
        app,
        host=settings.host,
        port=settings.port,
        log_level=settings.log_level.lower(),
    )


if __name__ == "__main__":
    main()
