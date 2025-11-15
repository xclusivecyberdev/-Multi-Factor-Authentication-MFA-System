"""
Configuration management for MFA System
Handles all application settings with security best practices
"""
from pydantic_settings import BaseSettings
from typing import Optional
import secrets


class Settings(BaseSettings):
    """Application settings with environment variable support"""

    # Application
    APP_NAME: str = "MFA Authentication System"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = False

    # Security
    SECRET_KEY: str = secrets.token_urlsafe(32)
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # Session Management
    SESSION_COOKIE_NAME: str = "mfa_session"
    SESSION_COOKIE_SECURE: bool = True
    SESSION_COOKIE_HTTPONLY: bool = True
    SESSION_COOKIE_SAMESITE: str = "lax"
    SESSION_MAX_AGE: int = 3600  # 1 hour

    # Redis for session storage
    REDIS_URL: str = "redis://localhost:6379/0"
    REDIS_SESSION_PREFIX: str = "session:"
    REDIS_MFA_PREFIX: str = "mfa:"

    # Database
    DATABASE_URL: str = "sqlite+aiosqlite:///./mfa_system.db"

    # TOTP Settings
    TOTP_ISSUER: str = "MFA System"
    TOTP_PERIOD: int = 30  # seconds
    TOTP_DIGITS: int = 6
    TOTP_WINDOW: int = 1  # Allow 1 step before/after for clock skew

    # SMS Settings (Twilio)
    TWILIO_ACCOUNT_SID: Optional[str] = None
    TWILIO_AUTH_TOKEN: Optional[str] = None
    TWILIO_PHONE_NUMBER: Optional[str] = None
    SMS_CODE_LENGTH: int = 6
    SMS_CODE_EXPIRE_MINUTES: int = 5

    # Email Settings (for recovery)
    SMTP_HOST: str = "smtp.gmail.com"
    SMTP_PORT: int = 587
    SMTP_USERNAME: Optional[str] = None
    SMTP_PASSWORD: Optional[str] = None
    SMTP_FROM_EMAIL: str = "noreply@mfasystem.com"

    # Backup Codes
    BACKUP_CODES_COUNT: int = 10
    BACKUP_CODE_LENGTH: int = 8

    # Rate Limiting
    RATE_LIMIT_ENABLED: bool = True
    RATE_LIMIT_PER_MINUTE: int = 5
    RATE_LIMIT_PER_HOUR: int = 50

    # Account Recovery
    RECOVERY_TOKEN_EXPIRE_HOURS: int = 24

    # Biometric Settings
    BIOMETRIC_CHALLENGE_LENGTH: int = 32
    BIOMETRIC_TIMEOUT_SECONDS: int = 60

    # Password Requirements
    MIN_PASSWORD_LENGTH: int = 8
    REQUIRE_UPPERCASE: bool = True
    REQUIRE_LOWERCASE: bool = True
    REQUIRE_DIGITS: bool = True
    REQUIRE_SPECIAL_CHARS: bool = True

    # CORS Settings
    CORS_ORIGINS: list = ["http://localhost:3000", "http://localhost:8000"]

    class Config:
        env_file = ".env"
        env_file_encoding = 'utf-8'
        case_sensitive = True


# Global settings instance
settings = Settings()
