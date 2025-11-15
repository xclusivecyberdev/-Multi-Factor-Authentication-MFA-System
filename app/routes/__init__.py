"""API routes for MFA system"""
from .auth import router as auth_router
from .mfa import router as mfa_router
from .recovery import router as recovery_router
from .user import router as user_router

__all__ = [
    "auth_router",
    "mfa_router",
    "recovery_router",
    "user_router",
]
