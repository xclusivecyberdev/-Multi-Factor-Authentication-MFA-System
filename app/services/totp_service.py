"""
TOTP (Time-based One-Time Password) Service
Implements authenticator app integration with QR code generation
"""
import pyotp
import qrcode
from io import BytesIO
import base64
from typing import Tuple, Optional
from config.settings import settings


class TOTPService:
    """Service for TOTP-based MFA"""

    @staticmethod
    def generate_secret() -> str:
        """
        Generate a random secret key for TOTP
        Returns: Base32-encoded secret
        """
        return pyotp.random_base32()

    @staticmethod
    def get_provisioning_uri(secret: str, username: str, issuer: str = None) -> str:
        """
        Generate provisioning URI for QR code

        Args:
            secret: TOTP secret key
            username: User's username or email
            issuer: Application name

        Returns:
            Provisioning URI string
        """
        if issuer is None:
            issuer = settings.TOTP_ISSUER

        totp = pyotp.TOTP(secret, digits=settings.TOTP_DIGITS, interval=settings.TOTP_PERIOD)
        return totp.provisioning_uri(name=username, issuer_name=issuer)

    @staticmethod
    def generate_qr_code(provisioning_uri: str) -> str:
        """
        Generate QR code image from provisioning URI

        Args:
            provisioning_uri: URI for TOTP setup

        Returns:
            Base64-encoded QR code image
        """
        # Create QR code
        qr = qrcode.QRCode(
            version=1,
            error_correction=qrcode.constants.ERROR_CORRECT_L,
            box_size=10,
            border=4,
        )
        qr.add_data(provisioning_uri)
        qr.make(fit=True)

        # Create image
        img = qr.make_image(fill_color="black", back_color="white")

        # Convert to base64
        buffered = BytesIO()
        img.save(buffered, format="PNG")
        img_str = base64.b64encode(buffered.getvalue()).decode()

        return f"data:image/png;base64,{img_str}"

    @staticmethod
    def verify_token(secret: str, token: str) -> bool:
        """
        Verify TOTP token

        Args:
            secret: TOTP secret key
            token: Token to verify (6 digits)

        Returns:
            True if valid, False otherwise
        """
        totp = pyotp.TOTP(secret, digits=settings.TOTP_DIGITS, interval=settings.TOTP_PERIOD)

        # Verify with window to account for clock skew
        return totp.verify(token, valid_window=settings.TOTP_WINDOW)

    @staticmethod
    def get_current_token(secret: str) -> str:
        """
        Get current TOTP token (for testing/debugging)

        Args:
            secret: TOTP secret key

        Returns:
            Current 6-digit token
        """
        totp = pyotp.TOTP(secret, digits=settings.TOTP_DIGITS, interval=settings.TOTP_PERIOD)
        return totp.now()

    @staticmethod
    def setup_totp_for_user(username: str) -> Tuple[str, str, str]:
        """
        Complete TOTP setup for a user

        Args:
            username: User's username or email

        Returns:
            Tuple of (secret, provisioning_uri, qr_code_base64)
        """
        secret = TOTPService.generate_secret()
        provisioning_uri = TOTPService.get_provisioning_uri(secret, username)
        qr_code = TOTPService.generate_qr_code(provisioning_uri)

        return secret, provisioning_uri, qr_code

    @staticmethod
    def validate_token_format(token: str) -> bool:
        """
        Validate token format (should be 6 digits)

        Args:
            token: Token to validate

        Returns:
            True if format is valid
        """
        return token.isdigit() and len(token) == settings.TOTP_DIGITS
