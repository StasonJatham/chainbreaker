"""
Webhook subscription endpoints.
"""
from fastapi import APIRouter, HTTPException

from src.api.app import get_polling_service
from src.models.registry import WebhookSubscription
from src.schemas.api import (
    WebhookListResponse,
    WebhookSubscribeRequest,
    WebhookSubscribeResponse,
    WebhookUnsubscribeRequest,
)

router = APIRouter()


@router.post("/subscribe", response_model=WebhookSubscribeResponse)
async def subscribe_webhook(
    request: WebhookSubscribeRequest,
) -> WebhookSubscribeResponse:
    """Subscribe a webhook URL to receive package change notifications."""
    service = get_polling_service()
    
    subscription = WebhookSubscription(
        url=request.url,
        registries=request.registries,
    )
    
    success = service.add_webhook_subscription(subscription)
    
    if not success:
        raise HTTPException(status_code=400, detail="URL already subscribed")
    
    return WebhookSubscribeResponse(
        status="subscribed",
        url=str(request.url),
        registries=request.registries,
        total_subscriptions=len(service.webhook_subscriptions),
    )


@router.post("/unsubscribe")
async def unsubscribe_webhook(request: WebhookUnsubscribeRequest) -> dict:
    """Unsubscribe a webhook URL."""
    service = get_polling_service()
    
    success = service.remove_webhook_subscription(request.url)
    
    if not success:
        raise HTTPException(status_code=404, detail="Subscription not found")
    
    return {
        "status": "unsubscribed",
        "url": request.url,
        "total_subscriptions": len(service.webhook_subscriptions),
    }


@router.get("/list", response_model=WebhookListResponse)
async def list_webhooks() -> WebhookListResponse:
    """List all active webhook subscriptions."""
    service = get_polling_service()
    
    subscriptions = [
        {
            "url": str(sub.url),
            "registries": sub.registries or "all",
        }
        for sub in service.webhook_subscriptions
    ]
    
    return WebhookListResponse(
        subscriptions=subscriptions,
        total=len(subscriptions),
    )
