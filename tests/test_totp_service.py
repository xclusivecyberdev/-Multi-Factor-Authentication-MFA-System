"""
Tests for TOTP service
"""
import pytest
from app.services.totp_service import TOTPService
import pyotp


def test_generate_secret():
    """Test secret generation"""
    secret = TOTPService.generate_secret()

    assert isinstance(secret, str)
    assert len(secret) == 32  # Base32 encoded
    # Should be valid base32
    assert all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" for c in secret)


def test_get_provisioning_uri():
    """Test provisioning URI generation"""
    secret = TOTPService.generate_secret()
    username = "test@example.com"

    uri = TOTPService.get_provisioning_uri(secret, username)

    assert uri.startswith("otpauth://totp/")
    assert username in uri
    assert secret in uri


def test_generate_qr_code():
    """Test QR code generation"""
    secret = TOTPService.generate_secret()
    uri = TOTPService.get_provisioning_uri(secret, "test@example.com")

    qr_code = TOTPService.generate_qr_code(uri)

    assert isinstance(qr_code, str)
    assert qr_code.startswith("data:image/png;base64,")


def test_verify_token():
    """Test token verification"""
    secret = TOTPService.generate_secret()

    # Get current valid token
    totp = pyotp.TOTP(secret, digits=6, interval=30)
    valid_token = totp.now()

    # Should verify successfully
    assert TOTPService.verify_token(secret, valid_token) is True

    # Invalid token should fail
    assert TOTPService.verify_token(secret, "000000") is False


def test_get_current_token():
    """Test getting current token"""
    secret = TOTPService.generate_secret()
    token = TOTPService.get_current_token(secret)

    assert isinstance(token, str)
    assert len(token) == 6
    assert token.isdigit()

    # Verify the token works
    assert TOTPService.verify_token(secret, token) is True


def test_setup_totp_for_user():
    """Test complete TOTP setup"""
    username = "test@example.com"

    secret, uri, qr_code = TOTPService.setup_totp_for_user(username)

    # Verify all components
    assert isinstance(secret, str)
    assert isinstance(uri, str)
    assert isinstance(qr_code, str)

    # Verify they're related
    assert secret in uri
    assert username in uri
    assert qr_code.startswith("data:image/png;base64,")


def test_validate_token_format():
    """Test token format validation"""
    # Valid formats
    assert TOTPService.validate_token_format("123456") is True

    # Invalid formats
    assert TOTPService.validate_token_format("12345") is False  # Too short
    assert TOTPService.validate_token_format("1234567") is False  # Too long
    assert TOTPService.validate_token_format("12345a") is False  # Non-numeric
    assert TOTPService.validate_token_format("") is False  # Empty
