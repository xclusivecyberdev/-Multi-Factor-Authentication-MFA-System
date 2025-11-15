"""
SMS-based verification service using Twilio
"""
import secrets
import string
from typing import Optional
from datetime import datetime, timedelta
from twilio.rest import Client
from twilio.base.exceptions import TwilioRestException
from config.settings import settings
import logging

logger = logging.getLogger(__name__)


class SMSService:
    """Service for SMS-based MFA"""

    def __init__(self):
        """Initialize Twilio client if credentials are available"""
        self.client = None
        if all([settings.TWILIO_ACCOUNT_SID, settings.TWILIO_AUTH_TOKEN]):
            try:
                self.client = Client(
                    settings.TWILIO_ACCOUNT_SID, settings.TWILIO_AUTH_TOKEN
                )
            except Exception as e:
                logger.error(f"Failed to initialize Twilio client: {e}")

    @staticmethod
    def generate_code(length: int = None) -> str:
        """
        Generate random numeric verification code

        Args:
            length: Length of code (default from settings)

        Returns:
            Numeric verification code
        """
        if length is None:
            length = settings.SMS_CODE_LENGTH

        return "".join(secrets.choice(string.digits) for _ in range(length))

    def send_verification_code(self, phone_number: str, code: str) -> bool:
        """
        Send verification code via SMS

        Args:
            phone_number: Recipient phone number (E.164 format)
            code: Verification code to send

        Returns:
            True if sent successfully, False otherwise
        """
        if not self.client:
            logger.warning("Twilio client not initialized. SMS sending disabled.")
            # In development/testing, log the code instead
            logger.info(f"[DEV MODE] Verification code for {phone_number}: {code}")
            return True

        try:
            message = self.client.messages.create(
                body=f"Your {settings.TOTP_ISSUER} verification code is: {code}. Valid for {settings.SMS_CODE_EXPIRE_MINUTES} minutes.",
                from_=settings.TWILIO_PHONE_NUMBER,
                to=phone_number,
            )

            logger.info(f"SMS sent successfully. SID: {message.sid}")
            return True

        except TwilioRestException as e:
            logger.error(f"Failed to send SMS to {phone_number}: {e}")
            return False

    @staticmethod
    def validate_phone_number(phone_number: str) -> bool:
        """
        Validate phone number format (basic validation)

        Args:
            phone_number: Phone number to validate

        Returns:
            True if format is valid
        """
        # Remove common formatting characters
        cleaned = phone_number.replace("+", "").replace("-", "").replace(" ", "").replace("(", "").replace(")", "")

        # Check if it's all digits and reasonable length
        return cleaned.isdigit() and 10 <= len(cleaned) <= 15

    @staticmethod
    def format_phone_number(phone_number: str) -> str:
        """
        Format phone number to E.164 standard

        Args:
            phone_number: Phone number to format

        Returns:
            Formatted phone number
        """
        # Remove formatting
        cleaned = phone_number.replace("+", "").replace("-", "").replace(" ", "").replace("(", "").replace(")", "")

        # Add + prefix if not present
        if not phone_number.startswith("+"):
            # Assume US if no country code
            if len(cleaned) == 10:
                cleaned = "1" + cleaned
            cleaned = "+" + cleaned

        return cleaned

    def send_verification_sms(self, phone_number: str) -> Optional[str]:
        """
        Generate and send verification code

        Args:
            phone_number: Recipient phone number

        Returns:
            Verification code if sent successfully, None otherwise
        """
        # Validate phone number
        if not self.validate_phone_number(phone_number):
            logger.error(f"Invalid phone number format: {phone_number}")
            return None

        # Format phone number
        formatted_phone = self.format_phone_number(phone_number)

        # Generate code
        code = self.generate_code()

        # Send SMS
        if self.send_verification_code(formatted_phone, code):
            return code

        return None

    @staticmethod
    def validate_code_format(code: str) -> bool:
        """
        Validate verification code format

        Args:
            code: Code to validate

        Returns:
            True if format is valid
        """
        return code.isdigit() and len(code) == settings.SMS_CODE_LENGTH
