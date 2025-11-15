"""
Security middleware for FastAPI
"""
from fastapi import Request, HTTPException, status, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from typing import Optional
from app.services.session_service import SessionService
from app.models.database import AsyncSessionLocal
from sqlalchemy import select
from app.models.user import User
import logging

logger = logging.getLogger(__name__)

security = HTTPBearer(auto_error=False)


class SecurityMiddleware:
    """Security middleware for request processing"""

    @staticmethod
    async def process_request(request: Request):
        """
        Process incoming request for security checks

        Args:
            request: FastAPI request object
        """
        # Log request
        logger.info(f"{request.method} {request.url.path} from {request.client.host}")

        # Add security headers to response
        @request.app.middleware("http")
        async def add_security_headers(request: Request, call_next):
            response = await call_next(request)
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["X-XSS-Protection"] = "1; mode=block"
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
            return response


async def get_current_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
) -> Optional[User]:
    """
    Dependency to get current authenticated user

    Args:
        request: FastAPI request
        credentials: Authorization credentials

    Returns:
        User object if authenticated, None otherwise

    Raises:
        HTTPException: If authentication fails
    """
    # Try to get token from Authorization header
    token = None
    if credentials:
        token = credentials.credentials
    else:
        # Try to get from cookie
        from config.settings import settings

        token = request.cookies.get(settings.SESSION_COOKIE_NAME)

    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Decode token
    payload = SessionService.decode_access_token(token)
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Get user from database
    user_id = payload.get("user_id")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token payload",
        )

    async with AsyncSessionLocal() as db:
        result = await db.execute(select(User).where(User.id == user_id))
        user = result.scalar_one_or_none()

        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User not found",
            )

        if not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="User account is disabled",
            )

        return user


async def get_current_active_user(
    current_user: User = Depends(get_current_user),
) -> User:
    """
    Dependency to get current active user

    Args:
        current_user: Current user from get_current_user

    Returns:
        Active user

    Raises:
        HTTPException: If user is not active
    """
    if not current_user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Inactive user",
        )
    return current_user


async def verify_mfa_session(
    request: Request,
    current_user: User = Depends(get_current_user),
) -> User:
    """
    Dependency to verify MFA has been completed for the session

    Args:
        request: FastAPI request
        current_user: Current authenticated user

    Returns:
        User if MFA is verified

    Raises:
        HTTPException: If MFA is required but not verified
    """
    # If user doesn't have MFA enabled, allow access
    if not current_user.mfa_enabled and not current_user.mfa_required:
        return current_user

    # Check if MFA has been verified in the session
    from config.settings import settings

    token = request.cookies.get(settings.SESSION_COOKIE_NAME)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="MFA verification required",
        )

    payload = SessionService.decode_access_token(token)
    if not payload or not payload.get("mfa_verified"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="MFA verification required",
        )

    return current_user


async def get_optional_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
) -> Optional[User]:
    """
    Dependency to get current user if authenticated, None otherwise

    Args:
        credentials: Authorization credentials

    Returns:
        User object if authenticated, None otherwise
    """
    try:
        if not credentials:
            return None

        token = credentials.credentials
        payload = SessionService.decode_access_token(token)

        if not payload:
            return None

        user_id = payload.get("user_id")
        if not user_id:
            return None

        async with AsyncSessionLocal() as db:
            result = await db.execute(select(User).where(User.id == user_id))
            user = result.scalar_one_or_none()
            return user

    except Exception as e:
        logger.warning(f"Failed to get optional user: {e}")
        return None
