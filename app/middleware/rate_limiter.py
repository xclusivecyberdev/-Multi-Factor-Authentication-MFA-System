"""
Rate limiting middleware
"""
from fastapi import Request, HTTPException, status
from slowapi import Limiter
from slowapi.util import get_remote_address
from config.settings import settings
import logging

logger = logging.getLogger(__name__)


def get_identifier(request: Request) -> str:
    """
    Get identifier for rate limiting (IP address or user ID)

    Args:
        request: FastAPI request

    Returns:
        Identifier string
    """
    # Try to get user ID from token if authenticated
    try:
        from app.services.session_service import SessionService

        token = request.cookies.get(settings.SESSION_COOKIE_NAME)
        if token:
            payload = SessionService.decode_access_token(token)
            if payload and payload.get("user_id"):
                return f"user:{payload['user_id']}"
    except Exception:
        pass

    # Fall back to IP address
    return get_remote_address(request)


# Initialize rate limiter
limiter = Limiter(
    key_func=get_identifier,
    default_limits=[] if not settings.RATE_LIMIT_ENABLED else None,
)


class RateLimiter:
    """Rate limiter for API endpoints"""

    @staticmethod
    def get_auth_limit() -> str:
        """Get rate limit for authentication endpoints"""
        return f"{settings.RATE_LIMIT_PER_MINUTE}/minute"

    @staticmethod
    def get_api_limit() -> str:
        """Get rate limit for API endpoints"""
        return f"{settings.RATE_LIMIT_PER_HOUR}/hour"

    @staticmethod
    def get_strict_limit() -> str:
        """Get strict rate limit for sensitive endpoints"""
        return "3/minute"


# Rate limit decorators for common use cases
def rate_limit_auth(func):
    """Decorator for authentication endpoints"""
    if settings.RATE_LIMIT_ENABLED:
        return limiter.limit(RateLimiter.get_auth_limit())(func)
    return func


def rate_limit_api(func):
    """Decorator for general API endpoints"""
    if settings.RATE_LIMIT_ENABLED:
        return limiter.limit(RateLimiter.get_api_limit())(func)
    return func


def rate_limit_strict(func):
    """Decorator for sensitive endpoints"""
    if settings.RATE_LIMIT_ENABLED:
        return limiter.limit(RateLimiter.get_strict_limit())(func)
    return func
