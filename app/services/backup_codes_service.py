"""
Backup codes service for account recovery
"""
import secrets
import string
from typing import List
from passlib.hash import bcrypt
from config.settings import settings


class BackupCodesService:
    """Service for generating and validating backup codes"""

    @staticmethod
    def generate_code(length: int = None) -> str:
        """
        Generate a single backup code

        Args:
            length: Length of code (default from settings)

        Returns:
            Alphanumeric backup code
        """
        if length is None:
            length = settings.BACKUP_CODE_LENGTH

        # Use alphanumeric characters (easier to read, no ambiguous chars)
        alphabet = string.ascii_uppercase + string.digits
        # Remove ambiguous characters: 0, O, 1, I, L
        alphabet = alphabet.replace("0", "").replace("O", "").replace("1", "").replace("I", "").replace("L", "")

        return "".join(secrets.choice(alphabet) for _ in range(length))

    @staticmethod
    def generate_codes(count: int = None) -> List[str]:
        """
        Generate multiple backup codes

        Args:
            count: Number of codes to generate (default from settings)

        Returns:
            List of backup codes
        """
        if count is None:
            count = settings.BACKUP_CODES_COUNT

        codes = []
        # Ensure uniqueness
        while len(codes) < count:
            code = BackupCodesService.generate_code()
            if code not in codes:
                codes.append(code)

        return codes

    @staticmethod
    def format_code(code: str) -> str:
        """
        Format code for display (e.g., XXXX-XXXX)

        Args:
            code: Code to format

        Returns:
            Formatted code
        """
        # Split into groups of 4
        groups = [code[i : i + 4] for i in range(0, len(code), 4)]
        return "-".join(groups)

    @staticmethod
    def hash_code(code: str) -> str:
        """
        Hash backup code for secure storage

        Args:
            code: Code to hash

        Returns:
            Hashed code
        """
        return bcrypt.hash(code)

    @staticmethod
    def verify_code(code: str, code_hash: str) -> bool:
        """
        Verify backup code against hash

        Args:
            code: Code to verify
            code_hash: Stored hash

        Returns:
            True if code matches hash
        """
        try:
            return bcrypt.verify(code, code_hash)
        except Exception:
            return False

    @staticmethod
    def validate_code_format(code: str) -> bool:
        """
        Validate backup code format

        Args:
            code: Code to validate

        Returns:
            True if format is valid
        """
        # Remove hyphens for validation
        cleaned = code.replace("-", "")
        return cleaned.isalnum() and len(cleaned) == settings.BACKUP_CODE_LENGTH

    @staticmethod
    def generate_formatted_codes(count: int = None) -> List[dict]:
        """
        Generate backup codes with both plain and formatted versions

        Args:
            count: Number of codes to generate

        Returns:
            List of dicts with 'code', 'formatted', and 'hash' keys
        """
        codes = BackupCodesService.generate_codes(count)

        return [
            {
                "code": code,
                "formatted": BackupCodesService.format_code(code),
                "hash": BackupCodesService.hash_code(code),
            }
            for code in codes
        ]
