"""
Authentication service - main orchestrator for all auth operations
"""
from passlib.hash import bcrypt
from typing import Optional, Dict, Any
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


class AuthService:
    """Main authentication service"""

    @staticmethod
    def hash_password(password: str) -> str:
        """
        Hash password using bcrypt

        Args:
            password: Plain text password

        Returns:
            Hashed password
        """
        return bcrypt.hash(password)

    @staticmethod
    def verify_password(password: str, password_hash: str) -> bool:
        """
        Verify password against hash

        Args:
            password: Plain text password
            password_hash: Stored hash

        Returns:
            True if password matches
        """
        try:
            return bcrypt.verify(password, password_hash)
        except Exception:
            return False

    @staticmethod
    def validate_password_strength(password: str) -> Dict[str, Any]:
        """
        Validate password against security requirements

        Args:
            password: Password to validate

        Returns:
            Dictionary with validation results
        """
        from config.settings import settings

        errors = []
        requirements = []

        # Length check
        if len(password) < settings.MIN_PASSWORD_LENGTH:
            errors.append(f"Password must be at least {settings.MIN_PASSWORD_LENGTH} characters")
        requirements.append(
            {
                "rule": f"At least {settings.MIN_PASSWORD_LENGTH} characters",
                "met": len(password) >= settings.MIN_PASSWORD_LENGTH,
            }
        )

        # Uppercase check
        if settings.REQUIRE_UPPERCASE and not any(c.isupper() for c in password):
            errors.append("Password must contain at least one uppercase letter")
        requirements.append(
            {
                "rule": "At least one uppercase letter",
                "met": any(c.isupper() for c in password),
            }
        )

        # Lowercase check
        if settings.REQUIRE_LOWERCASE and not any(c.islower() for c in password):
            errors.append("Password must contain at least one lowercase letter")
        requirements.append(
            {
                "rule": "At least one lowercase letter",
                "met": any(c.islower() for c in password),
            }
        )

        # Digit check
        if settings.REQUIRE_DIGITS and not any(c.isdigit() for c in password):
            errors.append("Password must contain at least one digit")
        requirements.append(
            {"rule": "At least one digit", "met": any(c.isdigit() for c in password)}
        )

        # Special character check
        if settings.REQUIRE_SPECIAL_CHARS:
            special_chars = "!@#$%^&*()_+-=[]{}|;:,.<>?"
            if not any(c in special_chars for c in password):
                errors.append("Password must contain at least one special character")
            requirements.append(
                {
                    "rule": "At least one special character",
                    "met": any(c in special_chars for c in password),
                }
            )

        return {
            "valid": len(errors) == 0,
            "errors": errors,
            "requirements": requirements,
        }

    @staticmethod
    def validate_email(email: str) -> bool:
        """
        Validate email format

        Args:
            email: Email to validate

        Returns:
            True if valid
        """
        import re

        pattern = r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"
        return re.match(pattern, email) is not None

    @staticmethod
    def validate_username(username: str) -> bool:
        """
        Validate username format

        Args:
            username: Username to validate

        Returns:
            True if valid
        """
        # Alphanumeric, underscores, hyphens, 3-30 characters
        import re

        pattern = r"^[a-zA-Z0-9_-]{3,30}$"
        return re.match(pattern, username) is not None

    @staticmethod
    def should_lock_account(failed_attempts: int) -> bool:
        """
        Determine if account should be locked based on failed attempts

        Args:
            failed_attempts: Number of failed login attempts

        Returns:
            True if account should be locked
        """
        # Lock after 5 failed attempts
        return failed_attempts >= 5

    @staticmethod
    def get_lock_duration(failed_attempts: int) -> int:
        """
        Get account lock duration in minutes

        Args:
            failed_attempts: Number of failed attempts

        Returns:
            Lock duration in minutes
        """
        # Progressive lockout: 15, 30, 60 minutes
        if failed_attempts >= 10:
            return 60
        elif failed_attempts >= 7:
            return 30
        else:
            return 15

    @staticmethod
    def is_account_locked(locked_until: Optional[datetime]) -> bool:
        """
        Check if account is currently locked

        Args:
            locked_until: Lock expiry time

        Returns:
            True if account is locked
        """
        if locked_until is None:
            return False
        return datetime.utcnow() < locked_until

    @staticmethod
    def sanitize_user_data(user_data: dict) -> dict:
        """
        Remove sensitive data from user object for API responses

        Args:
            user_data: User data dictionary

        Returns:
            Sanitized user data
        """
        sensitive_fields = ["password_hash", "password"]

        return {k: v for k, v in user_data.items() if k not in sensitive_fields}
