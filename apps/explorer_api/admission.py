import hashlib
import hmac
import os

from fastapi import HTTPException, Request


def client_key(request: Request, purpose: str = "Discovery") -> str:
    """Keyed hash of the TCP peer; caller-supplied forwarding headers are never a limiter identity."""
    secret = os.environ.get("EXPLORER_RATE_KEY") or os.environ.get("POSTGRES_PASSWORD")
    if not secret:
        raise HTTPException(503, f"{purpose} submission not configured")
    peer = request.client.host if request.client else "unknown"
    return hmac.new(secret.encode(), peer.encode(), hashlib.sha256).hexdigest()
