"""
User management routes
"""
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.models.database import get_db
from app.models.user import User
from app.models.audit_log import AuditLog
from app.middleware.security import get_current_user
from typing import List
import logging

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/user", tags=["User"])


# Response Models
class UserProfile(BaseModel):
    id: str
    username: str
    email: str
    is_active: bool
    is_verified: bool
    email_verified: bool
    mfa_enabled: bool
    mfa_required: bool
    created_at: str
    last_login: str = None

    class Config:
        from_attributes = True


class AuditLogEntry(BaseModel):
    id: str
    event_type: str
    event_description: str = None
    event_status: str
    ip_address: str = None
    created_at: str

    class Config:
        from_attributes = True


@router.get("/profile", response_model=UserProfile)
async def get_profile(
    current_user: User = Depends(get_current_user),
):
    """
    Get current user's profile
    """
    return UserProfile(
        id=current_user.id,
        username=current_user.username,
        email=current_user.email,
        is_active=current_user.is_active,
        is_verified=current_user.is_verified,
        email_verified=current_user.email_verified,
        mfa_enabled=current_user.mfa_enabled,
        mfa_required=current_user.mfa_required,
        created_at=current_user.created_at.isoformat(),
        last_login=current_user.last_login.isoformat() if current_user.last_login else None,
    )


@router.get("/audit-logs", response_model=List[AuditLogEntry])
async def get_audit_logs(
    limit: int = 50,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Get audit logs for current user

    Returns recent security events and activities.
    """
    result = await db.execute(
        select(AuditLog)
        .where(AuditLog.user_id == current_user.id)
        .order_by(AuditLog.created_at.desc())
        .limit(limit)
    )
    logs = result.scalars().all()

    return [
        AuditLogEntry(
            id=log.id,
            event_type=log.event_type,
            event_description=log.event_description,
            event_status=log.event_status,
            ip_address=log.ip_address,
            created_at=log.created_at.isoformat(),
        )
        for log in logs
    ]


@router.delete("/account")
async def delete_account(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Delete current user's account

    WARNING: This action is irreversible!
    """
    # In production, you might want to:
    # 1. Require password confirmation
    # 2. Send confirmation email
    # 3. Implement soft delete with grace period

    user_id = current_user.id
    username = current_user.username

    # Delete user (cascade will handle related records)
    await db.delete(current_user)
    await db.commit()

    logger.warning(f"User account deleted: {username} (ID: {user_id})")

    return {"message": "Account deleted successfully"}
