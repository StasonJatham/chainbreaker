"""
WebSocket endpoint for real-time updates.
"""
from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from src.api.app import get_polling_service
from src.core.logging import get_logger

logger = get_logger(__name__)
router = APIRouter()


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket) -> None:
    """
    WebSocket endpoint for real-time package change notifications.
    
    Clients will receive:
    - Connection confirmation with enabled registries
    - Real-time package change events
    - Scan alerts for detected threats (if auto-scan enabled)
    """
    service = get_polling_service()
    
    await websocket.accept()
    service.add_websocket(websocket)
    
    try:
        # Send initial connection message
        await websocket.send_json({
            "type": "connected",
            "message": "Connected to multi-registry package monitor",
            "enabled_registries": list(service.adapters.keys()),
        })
        
        # Keep connection alive and listen for client messages
        while True:
            await websocket.receive_text()
            
    except WebSocketDisconnect:
        logger.info("WebSocket client disconnected")
    except Exception as e:
        logger.error(f"WebSocket error: {e}")
    finally:
        service.remove_websocket(websocket)
