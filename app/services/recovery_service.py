"""
Account recovery service for password reset and MFA recovery
"""
import secrets
from typing import Optional
from datetime import datetime, timedelta
from passlib.hash import bcrypt
from config.settings import settings
import logging

logger = logging.getLogger(__name__)


class RecoveryService:
    """Service for account recovery mechanisms"""

    @staticmethod
    def generate_recovery_token() -> str:
        """
        Generate secure recovery token

        Returns:
            URL-safe recovery token
        """
        return secrets.token_urlsafe(32)

    @staticmethod
    def hash_token(token: str) -> str:
        """
        Hash recovery token for storage

        Args:
            token: Token to hash

        Returns:
            Hashed token
        """
        return bcrypt.hash(token)

    @staticmethod
    def verify_token(token: str, token_hash: str) -> bool:
        """
        Verify recovery token against hash

        Args:
            token: Token to verify
            token_hash: Stored hash

        Returns:
            True if token matches
        """
        try:
            return bcrypt.verify(token, token_hash)
        except Exception:
            return False

    @staticmethod
    def get_token_expiry() -> datetime:
        """
        Get expiry time for recovery token

        Returns:
            Expiry datetime
        """
        return datetime.utcnow() + timedelta(hours=settings.RECOVERY_TOKEN_EXPIRE_HOURS)

    @staticmethod
    def is_token_expired(expires_at: datetime) -> bool:
        """
        Check if recovery token has expired

        Args:
            expires_at: Token expiry time

        Returns:
            True if expired
        """
        return datetime.utcnow() > expires_at

    @staticmethod
    def create_recovery_link(token: str, base_url: str, recovery_type: str) -> str:
        """
        Create recovery link for email

        Args:
            token: Recovery token
            base_url: Application base URL
            recovery_type: Type of recovery (password_reset, mfa_reset, etc.)

        Returns:
            Complete recovery URL
        """
        return f"{base_url}/recovery/{recovery_type}?token={token}"

    @staticmethod
    async def send_recovery_email(
        email: str, recovery_link: str, recovery_type: str
    ) -> bool:
        """
        Send recovery email (simulated)

        In production, integrate with an email service

        Args:
            email: Recipient email
            recovery_link: Recovery URL
            recovery_type: Type of recovery

        Returns:
            True if sent successfully
        """
        # Simulate email sending
        logger.info(f"[EMAIL] Recovery link for {email}: {recovery_link}")

        # In production, use aiosmtplib or email service like SendGrid
        subject_map = {
            "password_reset": "Password Reset Request",
            "mfa_reset": "MFA Reset Request",
            "email_verification": "Verify Your Email",
        }

        subject = subject_map.get(recovery_type, "Account Recovery")

        email_body = f"""
        Hello,

        You have requested {subject.lower()}.

        Click the link below to proceed:
        {recovery_link}

        This link will expire in {settings.RECOVERY_TOKEN_EXPIRE_HOURS} hours.

        If you did not request this, please ignore this email.

        Thanks,
        {settings.TOTP_ISSUER}
        """

        logger.info(f"Subject: {subject}")
        logger.info(f"Body: {email_body}")

        # Return True to simulate successful send
        return True

    @staticmethod
    def generate_temporary_access_code() -> str:
        """
        Generate temporary access code for emergency access

        Returns:
            6-digit numeric code
        """
        return str(secrets.randbelow(1000000)).zfill(6)

    @staticmethod
    def validate_recovery_code(code: str) -> bool:
        """
        Validate recovery code format

        Args:
            code: Code to validate

        Returns:
            True if format is valid
        """
        return code.isdigit() and len(code) == 6


class EmailService:
    """Email service for sending recovery and verification emails"""

    def __init__(self):
        """Initialize email service"""
        self.smtp_host = settings.SMTP_HOST
        self.smtp_port = settings.SMTP_PORT
        self.smtp_username = settings.SMTP_USERNAME
        self.smtp_password = settings.SMTP_PASSWORD
        self.from_email = settings.SMTP_FROM_EMAIL

    async def send_email(
        self,
        to_email: str,
        subject: str,
        body: str,
        html_body: Optional[str] = None,
    ) -> bool:
        """
        Send email via SMTP

        Args:
            to_email: Recipient email
            subject: Email subject
            body: Plain text body
            html_body: HTML body (optional)

        Returns:
            True if sent successfully
        """
        # Simulate email sending in development
        if not all([self.smtp_username, self.smtp_password]):
            logger.warning("SMTP credentials not configured. Email sending disabled.")
            logger.info(f"[DEV MODE] Email to {to_email}:")
            logger.info(f"Subject: {subject}")
            logger.info(f"Body: {body}")
            return True

        try:
            # In production, use aiosmtplib for async email sending
            import aiosmtplib
            from email.mime.text import MIMEText
            from email.mime.multipart import MIMEMultipart

            message = MIMEMultipart("alternative")
            message["Subject"] = subject
            message["From"] = self.from_email
            message["To"] = to_email

            # Add plain text
            text_part = MIMEText(body, "plain")
            message.attach(text_part)

            # Add HTML if provided
            if html_body:
                html_part = MIMEText(html_body, "html")
                message.attach(html_part)

            # Send email
            await aiosmtplib.send(
                message,
                hostname=self.smtp_host,
                port=self.smtp_port,
                username=self.smtp_username,
                password=self.smtp_password,
                start_tls=True,
            )

            logger.info(f"Email sent successfully to {to_email}")
            return True

        except Exception as e:
            logger.error(f"Failed to send email to {to_email}: {e}")
            return False
