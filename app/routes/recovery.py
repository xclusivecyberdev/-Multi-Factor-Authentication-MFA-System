"""
Account recovery routes
"""
from fastapi import APIRouter, Depends, HTTPException, status, Request
from pydantic import BaseModel, EmailStr
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from datetime import datetime
from app.models.database import get_db
from app.models.user import User
from app.models.recovery_token import RecoveryToken
from app.services.recovery_service import RecoveryService, EmailService
from app.services.auth_service import AuthService
from app.middleware.rate_limiter import limiter, RateLimiter
import logging

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/recovery", tags=["Recovery"])


# Request/Response Models
class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirm(BaseModel):
    token: str
    new_password: str


class MFAResetRequest(BaseModel):
    email: EmailStr


# Initialize services
email_service = EmailService()
recovery_service = RecoveryService()


@router.post("/password-reset/request")
@limiter.limit(RateLimiter.get_strict_limit())
async def request_password_reset(
    request: Request,
    data: PasswordResetRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Request password reset

    Sends password reset email with recovery link.
    """
    # Find user
    result = await db.execute(select(User).where(User.email == data.email))
    user = result.scalar_one_or_none()

    # Always return success to prevent email enumeration
    if not user:
        logger.warning(f"Password reset requested for non-existent email: {data.email}")
        return {"message": "If the email exists, a password reset link has been sent"}

    # Generate recovery token
    token = recovery_service.generate_recovery_token()
    token_hash = recovery_service.hash_token(token)
    expires_at = recovery_service.get_token_expiry()

    # Store recovery token
    recovery_token = RecoveryToken(
        user_id=user.id,
        token_hash=token_hash,
        token_type="password_reset",
        expires_at=expires_at,
    )
    db.add(recovery_token)
    await db.commit()

    # Create recovery link
    base_url = str(request.base_url).rstrip("/")
    recovery_link = recovery_service.create_recovery_link(
        token, base_url, "password-reset"
    )

    # Send email
    await recovery_service.send_recovery_email(
        user.email, recovery_link, "password_reset"
    )

    logger.info(f"Password reset requested for user: {user.username}")

    return {"message": "If the email exists, a password reset link has been sent"}


@router.post("/password-reset/confirm")
@limiter.limit(RateLimiter.get_auth_limit())
async def confirm_password_reset(
    request: Request,
    data: PasswordResetConfirm,
    db: AsyncSession = Depends(get_db),
):
    """
    Confirm password reset with token

    Sets new password for the account.
    """
    # Validate new password
    password_validation = AuthService.validate_password_strength(data.new_password)
    if not password_validation["valid"]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "message": "Password does not meet security requirements",
                "errors": password_validation["errors"],
            },
        )

    # Find all password reset tokens (need to check all due to hashing)
    result = await db.execute(
        select(RecoveryToken).where(
            RecoveryToken.token_type == "password_reset",
            RecoveryToken.is_used == False,
        )
    )
    tokens = result.scalars().all()

    # Find matching token
    matching_token = None
    for token in tokens:
        if recovery_service.verify_token(data.token, token.token_hash):
            matching_token = token
            break

    if not matching_token:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired reset token",
        )

    # Check if token is expired
    if recovery_service.is_token_expired(matching_token.expires_at):
        matching_token.is_used = True
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Reset token has expired",
        )

    # Get user
    result = await db.execute(
        select(User).where(User.id == matching_token.user_id)
    )
    user = result.scalar_one_or_none()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    # Update password
    user.password_hash = AuthService.hash_password(data.new_password)
    user.failed_login_attempts = 0
    user.locked_until = None

    # Mark token as used
    matching_token.is_used = True
    matching_token.used_at = datetime.utcnow()

    await db.commit()

    logger.info(f"Password reset successful for user: {user.username}")

    return {"message": "Password reset successful"}


@router.post("/mfa-reset/request")
@limiter.limit(RateLimiter.get_strict_limit())
async def request_mfa_reset(
    request: Request,
    data: MFAResetRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Request MFA reset

    Sends email with MFA reset link for account recovery.
    """
    # Find user
    result = await db.execute(select(User).where(User.email == data.email))
    user = result.scalar_one_or_none()

    # Always return success to prevent email enumeration
    if not user:
        logger.warning(f"MFA reset requested for non-existent email: {data.email}")
        return {"message": "If the email exists, an MFA reset link has been sent"}

    if not user.mfa_enabled:
        return {"message": "If the email exists, an MFA reset link has been sent"}

    # Generate recovery token
    token = recovery_service.generate_recovery_token()
    token_hash = recovery_service.hash_token(token)
    expires_at = recovery_service.get_token_expiry()

    # Store recovery token
    recovery_token = RecoveryToken(
        user_id=user.id,
        token_hash=token_hash,
        token_type="mfa_reset",
        expires_at=expires_at,
    )
    db.add(recovery_token)
    await db.commit()

    # Create recovery link
    base_url = str(request.base_url).rstrip("/")
    recovery_link = recovery_service.create_recovery_link(token, base_url, "mfa-reset")

    # Send email
    await recovery_service.send_recovery_email(user.email, recovery_link, "mfa_reset")

    logger.info(f"MFA reset requested for user: {user.username}")

    return {"message": "If the email exists, an MFA reset link has been sent"}


@router.post("/mfa-reset/confirm")
@limiter.limit(RateLimiter.get_auth_limit())
async def confirm_mfa_reset(
    request: Request,
    token: str,
    db: AsyncSession = Depends(get_db),
):
    """
    Confirm MFA reset with token

    Disables all MFA methods for the account.
    """
    # Find all MFA reset tokens
    result = await db.execute(
        select(RecoveryToken).where(
            RecoveryToken.token_type == "mfa_reset",
            RecoveryToken.is_used == False,
        )
    )
    tokens = result.scalars().all()

    # Find matching token
    matching_token = None
    for t in tokens:
        if recovery_service.verify_token(token, t.token_hash):
            matching_token = t
            break

    if not matching_token:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired reset token",
        )

    # Check if token is expired
    if recovery_service.is_token_expired(matching_token.expires_at):
        matching_token.is_used = True
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Reset token has expired",
        )

    # Get user
    result = await db.execute(
        select(User).where(User.id == matching_token.user_id)
    )
    user = result.scalar_one_or_none()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    # Disable all MFA methods
    from app.models.mfa_method import MFAMethod

    result = await db.execute(
        select(MFAMethod).where(MFAMethod.user_id == user.id)
    )
    mfa_methods = result.scalars().all()

    for method in mfa_methods:
        method.is_active = False

    # Disable MFA on user
    user.mfa_enabled = False
    user.mfa_required = False

    # Mark token as used
    matching_token.is_used = True
    matching_token.used_at = datetime.utcnow()

    await db.commit()

    logger.info(f"MFA reset successful for user: {user.username}")

    return {"message": "MFA has been reset. Please set up new authentication methods."}


@router.get("/backup-codes/regenerate")
@limiter.limit(RateLimiter.get_api_limit())
async def regenerate_backup_codes(
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """
    Regenerate backup codes

    Requires authentication. Invalidates old codes and generates new ones.
    """
    from app.middleware.security import get_current_user
    from app.models.backup_code import BackupCode
    from app.services.backup_codes_service import BackupCodesService

    # This would need authentication
    # For now, just show the endpoint structure
    raise HTTPException(
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
        detail="This endpoint requires authenticated user",
    )
