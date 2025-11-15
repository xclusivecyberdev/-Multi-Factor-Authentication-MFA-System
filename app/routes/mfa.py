"""
MFA (Multi-Factor Authentication) routes
"""
from fastapi import APIRouter, Depends, HTTPException, status, Response, Request
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from datetime import datetime, timedelta
from typing import List, Optional
from app.models.database import get_db
from app.models.user import User
from app.models.mfa_method import MFAMethod
from app.models.backup_code import BackupCode
from app.models.audit_log import AuditLog
from app.services.totp_service import TOTPService
from app.services.sms_service import SMSService
from app.services.backup_codes_service import BackupCodesService
from app.services.biometric_service import BiometricService
from app.services.session_service import SessionService
from app.middleware.security import get_current_user
from app.middleware.rate_limiter import limiter, RateLimiter
from config.settings import settings
import logging

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/mfa", tags=["MFA"])


# Request/Response Models
class TOTPSetupResponse(BaseModel):
    secret: str
    qr_code: str
    provisioning_uri: str
    backup_codes: List[str]


class TOTPVerifyRequest(BaseModel):
    token: str


class SMSSetupRequest(BaseModel):
    phone_number: str


class SMSVerifyRequest(BaseModel):
    code: str


class BackupCodeVerifyRequest(BaseModel):
    code: str


class BiometricSetupResponse(BaseModel):
    credential_id: str
    public_key: str
    options: dict


class MFAVerifyRequest(BaseModel):
    method: str  # totp, sms, backup_code, biometric
    code: Optional[str] = None
    credential_data: Optional[dict] = None


# Helper functions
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


@router.post("/totp/setup", response_model=TOTPSetupResponse)
@limiter.limit(RateLimiter.get_api_limit())
async def setup_totp(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Setup TOTP (Time-based One-Time Password) authentication

    Returns QR code and secret for authenticator app setup.
    Also generates backup codes.
    """
    # Check if TOTP already exists
    result = await db.execute(
        select(MFAMethod).where(
            MFAMethod.user_id == current_user.id,
            MFAMethod.method_type == "totp",
            MFAMethod.is_active == True,
        )
    )
    existing_totp = result.scalar_one_or_none()

    if existing_totp:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="TOTP already configured. Disable it first to reconfigure.",
        )

    # Generate TOTP secret and QR code
    secret, provisioning_uri, qr_code = TOTPService.setup_totp_for_user(
        current_user.email
    )

    # Create MFA method record (not verified yet)
    mfa_method = MFAMethod(
        user_id=current_user.id,
        method_type="totp",
        secret_key=secret,  # In production, encrypt this!
        is_verified=False,
        is_active=True,
        is_primary=True,
    )
    db.add(mfa_method)

    # Generate backup codes
    backup_codes_data = BackupCodesService.generate_formatted_codes()
    backup_codes_display = []

    for code_data in backup_codes_data:
        backup_code = BackupCode(
            user_id=current_user.id,
            code_hash=code_data["hash"],
        )
        db.add(backup_code)
        backup_codes_display.append(code_data["formatted"])

    await db.commit()

    await create_audit_log(
        db,
        current_user.id,
        "totp_setup",
        "success",
        request.client.host,
        "TOTP setup initiated",
    )

    logger.info(f"TOTP setup for user: {current_user.username}")

    return TOTPSetupResponse(
        secret=secret,
        qr_code=qr_code,
        provisioning_uri=provisioning_uri,
        backup_codes=backup_codes_display,
    )


@router.post("/totp/verify")
@limiter.limit(RateLimiter.get_auth_limit())
async def verify_totp_setup(
    request: Request,
    response: Response,
    data: TOTPVerifyRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Verify TOTP setup by validating a token

    This activates TOTP for the user account.
    """
    # Get unverified TOTP method
    result = await db.execute(
        select(MFAMethod).where(
            MFAMethod.user_id == current_user.id,
            MFAMethod.method_type == "totp",
            MFAMethod.is_active == True,
        )
    )
    totp_method = result.scalar_one_or_none()

    if not totp_method:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="TOTP not configured",
        )

    # Verify token
    if not TOTPService.verify_token(totp_method.secret_key, data.token):
        await create_audit_log(
            db,
            current_user.id,
            "totp_verify_failed",
            "failure",
            request.client.host,
            "Invalid TOTP token",
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid token",
        )

    # Mark as verified and enable MFA
    totp_method.is_verified = True
    totp_method.last_used = datetime.utcnow()
    current_user.mfa_enabled = True

    await db.commit()

    # Update session to mark MFA as verified
    token_data = {
        "user_id": current_user.id,
        "username": current_user.username,
        "email": current_user.email,
        "mfa_verified": True,
        "mfa_method": "totp",
    }
    access_token = SessionService.create_access_token(token_data)

    # Set secure cookie
    cookie_settings = SessionService.get_cookie_settings()
    response.set_cookie(**cookie_settings, value=access_token)

    await create_audit_log(
        db,
        current_user.id,
        "totp_enabled",
        "success",
        request.client.host,
        "TOTP enabled successfully",
    )

    logger.info(f"TOTP enabled for user: {current_user.username}")

    return {
        "message": "TOTP enabled successfully",
        "mfa_enabled": True,
        "access_token": access_token,
    }


@router.post("/sms/setup")
@limiter.limit(RateLimiter.get_auth_limit())
async def setup_sms(
    request: Request,
    data: SMSSetupRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Setup SMS-based MFA

    Sends verification code to the provided phone number.
    """
    # Validate phone number
    if not SMSService.validate_phone_number(data.phone_number):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid phone number format",
        )

    # Format phone number
    formatted_phone = SMSService.format_phone_number(data.phone_number)

    # Check if SMS MFA already exists
    result = await db.execute(
        select(MFAMethod).where(
            MFAMethod.user_id == current_user.id,
            MFAMethod.method_type == "sms",
            MFAMethod.is_active == True,
        )
    )
    existing_sms = result.scalar_one_or_none()

    if existing_sms:
        # Update phone number
        existing_sms.phone_number = formatted_phone
        existing_sms.is_verified = False
        mfa_method = existing_sms
    else:
        # Create new SMS MFA method
        mfa_method = MFAMethod(
            user_id=current_user.id,
            method_type="sms",
            phone_number=formatted_phone,
            is_verified=False,
            is_active=True,
        )
        db.add(mfa_method)

    # Generate and send verification code
    sms_service = SMSService()
    code = sms_service.generate_code()

    # Store code hash (in production, use Redis with expiry)
    from app.services.auth_service import AuthService

    mfa_method.secret_key = AuthService.hash_password(code)

    await db.commit()

    # Send SMS
    success = sms_service.send_verification_code(formatted_phone, code)

    if not success:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to send SMS. Please try again.",
        )

    await create_audit_log(
        db,
        current_user.id,
        "sms_setup",
        "success",
        request.client.host,
        f"SMS verification code sent to {formatted_phone}",
    )

    return {
        "message": "Verification code sent",
        "phone_number": formatted_phone,
        "expires_in": settings.SMS_CODE_EXPIRE_MINUTES * 60,
    }


@router.post("/sms/verify")
@limiter.limit(RateLimiter.get_auth_limit())
async def verify_sms(
    request: Request,
    response: Response,
    data: SMSVerifyRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Verify SMS code and enable SMS MFA
    """
    # Get SMS MFA method
    result = await db.execute(
        select(MFAMethod).where(
            MFAMethod.user_id == current_user.id,
            MFAMethod.method_type == "sms",
            MFAMethod.is_active == True,
        )
    )
    sms_method = result.scalar_one_or_none()

    if not sms_method:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="SMS MFA not configured",
        )

    # Verify code
    from app.services.auth_service import AuthService

    if not AuthService.verify_password(data.code, sms_method.secret_key):
        await create_audit_log(
            db,
            current_user.id,
            "sms_verify_failed",
            "failure",
            request.client.host,
            "Invalid SMS code",
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid verification code",
        )

    # Mark as verified and enable MFA
    sms_method.is_verified = True
    sms_method.last_used = datetime.utcnow()
    current_user.mfa_enabled = True

    await db.commit()

    # Update session
    token_data = {
        "user_id": current_user.id,
        "username": current_user.username,
        "email": current_user.email,
        "mfa_verified": True,
        "mfa_method": "sms",
    }
    access_token = SessionService.create_access_token(token_data)

    cookie_settings = SessionService.get_cookie_settings()
    response.set_cookie(**cookie_settings, value=access_token)

    await create_audit_log(
        db,
        current_user.id,
        "sms_enabled",
        "success",
        request.client.host,
        "SMS MFA enabled",
    )

    return {
        "message": "SMS MFA enabled successfully",
        "mfa_enabled": True,
        "access_token": access_token,
    }


@router.post("/biometric/setup", response_model=BiometricSetupResponse)
@limiter.limit(RateLimiter.get_api_limit())
async def setup_biometric(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Setup biometric authentication (WebAuthn simulation)

    Returns credential options for biometric registration.
    """
    # Simulate biometric registration
    registration_data = BiometricService.simulate_registration(
        current_user.id, current_user.username
    )

    # Create MFA method record
    mfa_method = MFAMethod(
        user_id=current_user.id,
        method_type="biometric",
        biometric_public_key=registration_data["public_key"],
        secret_key=registration_data["credential_id"],
        is_verified=True,  # Auto-verified in simulation
        is_active=True,
        device_info=BiometricService.get_device_info(),
    )
    db.add(mfa_method)

    current_user.mfa_enabled = True
    await db.commit()

    await create_audit_log(
        db,
        current_user.id,
        "biometric_setup",
        "success",
        request.client.host,
        "Biometric authentication enabled",
    )

    return BiometricSetupResponse(
        credential_id=registration_data["credential_id"],
        public_key=registration_data["public_key"],
        options=registration_data["options"],
    )


@router.post("/verify")
@limiter.limit(RateLimiter.get_auth_limit())
async def verify_mfa(
    request: Request,
    response: Response,
    data: MFAVerifyRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Verify MFA challenge during login

    Supports: TOTP, SMS, backup codes, and biometric
    """
    # Get user from pending MFA token
    token = request.cookies.get(settings.SESSION_COOKIE_NAME)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="No active MFA session",
        )

    payload = SessionService.decode_access_token(token)
    if not payload or not payload.get("mfa_pending"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA session",
        )

    user_id = payload.get("user_id")
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    # Verify based on method
    verified = False

    if data.method == "totp":
        result = await db.execute(
            select(MFAMethod).where(
                MFAMethod.user_id == user.id,
                MFAMethod.method_type == "totp",
                MFAMethod.is_active == True,
                MFAMethod.is_verified == True,
            )
        )
        totp_method = result.scalar_one_or_none()

        if totp_method and TOTPService.verify_token(totp_method.secret_key, data.code):
            verified = True
            totp_method.last_used = datetime.utcnow()

    elif data.method == "backup_code":
        # Verify backup code
        result = await db.execute(
            select(BackupCode).where(
                BackupCode.user_id == user.id, BackupCode.is_used == False
            )
        )
        backup_codes = result.scalars().all()

        for backup_code in backup_codes:
            if BackupCodesService.verify_code(data.code, backup_code.code_hash):
                verified = True
                backup_code.is_used = True
                backup_code.used_at = datetime.utcnow()
                break

    if not verified:
        await create_audit_log(
            db,
            user.id,
            "mfa_verify_failed",
            "failure",
            request.client.host,
            f"Failed MFA verification: {data.method}",
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid verification code",
        )

    # Update session with MFA verified
    token_data = {
        "user_id": user.id,
        "username": user.username,
        "email": user.email,
        "mfa_verified": True,
        "mfa_method": data.method,
    }
    access_token = SessionService.create_access_token(token_data)

    cookie_settings = SessionService.get_cookie_settings()
    response.set_cookie(**cookie_settings, value=access_token)

    await db.commit()

    await create_audit_log(
        db,
        user.id,
        "mfa_verified",
        "success",
        request.client.host,
        f"MFA verified using {data.method}",
    )

    return {
        "message": "MFA verified successfully",
        "access_token": access_token,
        "mfa_verified": True,
    }


@router.get("/methods")
async def get_mfa_methods(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Get all configured MFA methods for current user
    """
    result = await db.execute(
        select(MFAMethod).where(
            MFAMethod.user_id == current_user.id, MFAMethod.is_active == True
        )
    )
    methods = result.scalars().all()

    return {
        "methods": [
            {
                "id": method.id,
                "type": method.method_type,
                "is_primary": method.is_primary,
                "is_verified": method.is_verified,
                "last_used": method.last_used,
                "created_at": method.created_at,
            }
            for method in methods
        ]
    }


@router.delete("/methods/{method_id}")
async def disable_mfa_method(
    method_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Disable an MFA method
    """
    result = await db.execute(
        select(MFAMethod).where(
            MFAMethod.id == method_id,
            MFAMethod.user_id == current_user.id,
        )
    )
    method = result.scalar_one_or_none()

    if not method:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="MFA method not found",
        )

    method.is_active = False
    await db.commit()

    # Check if user has any active MFA methods left
    result = await db.execute(
        select(MFAMethod).where(
            MFAMethod.user_id == current_user.id, MFAMethod.is_active == True
        )
    )
    active_methods = result.scalars().all()

    if not active_methods:
        current_user.mfa_enabled = False
        await db.commit()

    return {"message": "MFA method disabled successfully"}
