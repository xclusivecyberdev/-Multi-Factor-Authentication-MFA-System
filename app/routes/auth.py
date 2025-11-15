"""
Authentication routes
"""
from fastapi import APIRouter, Depends, HTTPException, status, Response, Request
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel, EmailStr
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from datetime import datetime, timedelta
from app.models.database import get_db
from app.models.user import User
from app.models.audit_log import AuditLog
from app.services.auth_service import AuthService
from app.services.session_service import SessionService
from app.middleware.rate_limiter import limiter, RateLimiter
from config.settings import settings
import logging

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["Authentication"])


# Request/Response Models
class RegisterRequest(BaseModel):
    username: str
    email: EmailStr
    password: str


class LoginRequest(BaseModel):
    username: str
    password: str


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user_id: str
    username: str
    email: str
    mfa_enabled: bool
    mfa_required: bool
    requires_mfa: bool = False


class PasswordChangeRequest(BaseModel):
    old_password: str
    new_password: str


# Helper function to create audit log
async def create_audit_log(
    db: AsyncSession,
    user_id: str,
    event_type: str,
    event_status: str,
    ip_address: str,
    description: str = None,
):
    """Create audit log entry"""
    audit_log = AuditLog(
        user_id=user_id,
        event_type=event_type,
        event_description=description,
        event_status=event_status,
        ip_address=ip_address,
    )
    db.add(audit_log)
    await db.commit()


@router.post("/register", status_code=status.HTTP_201_CREATED)
@limiter.limit(RateLimiter.get_auth_limit())
async def register(
    request: Request,
    data: RegisterRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Register a new user

    - **username**: Unique username (3-30 alphanumeric characters)
    - **email**: Valid email address
    - **password**: Strong password meeting security requirements
    """
    # Validate username
    if not AuthService.validate_username(data.username):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid username format. Use 3-30 alphanumeric characters, underscores, or hyphens.",
        )

    # Validate email
    if not AuthService.validate_email(data.email):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid email format",
        )

    # Validate password strength
    password_validation = AuthService.validate_password_strength(data.password)
    if not password_validation["valid"]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "message": "Password does not meet security requirements",
                "errors": password_validation["errors"],
                "requirements": password_validation["requirements"],
            },
        )

    # Check if username exists
    result = await db.execute(select(User).where(User.username == data.username))
    if result.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username already exists",
        )

    # Check if email exists
    result = await db.execute(select(User).where(User.email == data.email))
    if result.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email already registered",
        )

    # Create user
    user = User(
        username=data.username,
        email=data.email,
        password_hash=AuthService.hash_password(data.password),
        is_active=True,
        is_verified=False,
    )

    db.add(user)
    await db.commit()
    await db.refresh(user)

    # Create audit log
    await create_audit_log(
        db,
        user.id,
        "user_registration",
        "success",
        request.client.host,
        f"User {data.username} registered successfully",
    )

    logger.info(f"New user registered: {user.username}")

    return {
        "message": "User registered successfully",
        "user_id": user.id,
        "username": user.username,
        "email": user.email,
    }


@router.post("/login", response_model=LoginResponse)
@limiter.limit(RateLimiter.get_auth_limit())
async def login(
    request: Request,
    response: Response,
    data: LoginRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Authenticate user and create session

    - **username**: Username or email
    - **password**: User password

    Returns access token and user information.
    If MFA is enabled, requires_mfa will be True and MFA verification is needed.
    """
    # Find user
    result = await db.execute(
        select(User).where(
            (User.username == data.username) | (User.email == data.username)
        )
    )
    user = result.scalar_one_or_none()

    if not user:
        await create_audit_log(
            db,
            None,
            "login_failed",
            "failure",
            request.client.host,
            f"Login attempt for non-existent user: {data.username}",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    # Check if account is locked
    if AuthService.is_account_locked(user.locked_until):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Account is locked until {user.locked_until}",
        )

    # Verify password
    if not AuthService.verify_password(data.password, user.password_hash):
        # Increment failed attempts
        user.failed_login_attempts += 1

        # Lock account if needed
        if AuthService.should_lock_account(user.failed_login_attempts):
            lock_minutes = AuthService.get_lock_duration(user.failed_login_attempts)
            user.locked_until = datetime.utcnow() + timedelta(minutes=lock_minutes)
            logger.warning(
                f"Account locked for {lock_minutes} minutes: {user.username}"
            )

        await db.commit()

        await create_audit_log(
            db,
            user.id,
            "login_failed",
            "failure",
            request.client.host,
            f"Failed login attempt {user.failed_login_attempts}",
        )

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    # Check if user is active
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is disabled",
        )

    # Reset failed attempts on successful login
    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login = datetime.utcnow()
    await db.commit()

    # Check if MFA is enabled
    if user.mfa_enabled or user.mfa_required:
        # Create temporary token for MFA verification
        token_data = {
            "user_id": user.id,
            "username": user.username,
            "mfa_verified": False,
            "mfa_pending": True,
        }
        access_token = SessionService.create_access_token(
            token_data, expires_delta=timedelta(minutes=5)
        )

        await create_audit_log(
            db,
            user.id,
            "login_mfa_pending",
            "success",
            request.client.host,
            "Login successful, MFA verification required",
        )

        return LoginResponse(
            access_token=access_token,
            user_id=user.id,
            username=user.username,
            email=user.email,
            mfa_enabled=user.mfa_enabled,
            mfa_required=user.mfa_required,
            requires_mfa=True,
        )

    # Create access token (no MFA required)
    token_data = {
        "user_id": user.id,
        "username": user.username,
        "email": user.email,
        "mfa_verified": False,
    }
    access_token = SessionService.create_access_token(token_data)

    # Set secure cookie
    cookie_settings = SessionService.get_cookie_settings()
    response.set_cookie(
        **cookie_settings,
        value=access_token,
    )

    await create_audit_log(
        db,
        user.id,
        "login_success",
        "success",
        request.client.host,
        "Login successful",
    )

    logger.info(f"User logged in: {user.username}")

    return LoginResponse(
        access_token=access_token,
        user_id=user.id,
        username=user.username,
        email=user.email,
        mfa_enabled=user.mfa_enabled,
        mfa_required=user.mfa_required,
        requires_mfa=False,
    )


@router.post("/logout")
async def logout(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
):
    """
    Logout user and clear session
    """
    # Get user from token if available
    try:
        token = request.cookies.get(settings.SESSION_COOKIE_NAME)
        if token:
            payload = SessionService.decode_access_token(token)
            if payload and payload.get("user_id"):
                await create_audit_log(
                    db,
                    payload["user_id"],
                    "logout",
                    "success",
                    request.client.host,
                    "User logged out",
                )
    except Exception:
        pass

    # Clear cookie
    response.delete_cookie(settings.SESSION_COOKIE_NAME)

    return {"message": "Logged out successfully"}


@router.get("/validate")
async def validate_token(request: Request):
    """
    Validate current session token
    """
    token = request.cookies.get(settings.SESSION_COOKIE_NAME)

    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="No active session",
        )

    payload = SessionService.decode_access_token(token)

    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid session",
        )

    return {
        "valid": True,
        "user_id": payload.get("user_id"),
        "username": payload.get("username"),
        "mfa_verified": payload.get("mfa_verified", False),
    }
