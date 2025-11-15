"""
Tests for authentication service
"""
import pytest
from app.services.auth_service import AuthService


def test_hash_password():
    """Test password hashing"""
    password = "SecurePass123!"
    hashed = AuthService.hash_password(password)

    assert hashed != password
    assert len(hashed) > 0
    assert hashed.startswith("$2b$")  # bcrypt identifier


def test_verify_password():
    """Test password verification"""
    password = "SecurePass123!"
    hashed = AuthService.hash_password(password)

    # Correct password
    assert AuthService.verify_password(password, hashed) is True

    # Incorrect password
    assert AuthService.verify_password("WrongPassword!", hashed) is False


def test_validate_password_strength():
    """Test password strength validation"""
    # Strong password
    result = AuthService.validate_password_strength("SecurePass123!")
    assert result["valid"] is True
    assert len(result["errors"]) == 0

    # Too short
    result = AuthService.validate_password_strength("Short1!")
    assert result["valid"] is False
    assert any("at least" in error.lower() for error in result["errors"])

    # No uppercase
    result = AuthService.validate_password_strength("securepass123!")
    assert result["valid"] is False

    # No lowercase
    result = AuthService.validate_password_strength("SECUREPASS123!")
    assert result["valid"] is False

    # No digit
    result = AuthService.validate_password_strength("SecurePass!")
    assert result["valid"] is False

    # No special character
    result = AuthService.validate_password_strength("SecurePass123")
    assert result["valid"] is False


def test_validate_email():
    """Test email validation"""
    # Valid emails
    assert AuthService.validate_email("user@example.com") is True
    assert AuthService.validate_email("test.user@domain.co.uk") is True

    # Invalid emails
    assert AuthService.validate_email("invalid.email") is False
    assert AuthService.validate_email("@example.com") is False
    assert AuthService.validate_email("user@") is False


def test_validate_username():
    """Test username validation"""
    # Valid usernames
    assert AuthService.validate_username("user123") is True
    assert AuthService.validate_username("test_user") is True
    assert AuthService.validate_username("user-name") is True

    # Invalid usernames
    assert AuthService.validate_username("us") is False  # Too short
    assert AuthService.validate_username("user@name") is False  # Invalid character
    assert AuthService.validate_username("a" * 31) is False  # Too long


def test_account_locking():
    """Test account locking logic"""
    # Not locked
    assert AuthService.should_lock_account(0) is False
    assert AuthService.should_lock_account(4) is False

    # Should be locked
    assert AuthService.should_lock_account(5) is True
    assert AuthService.should_lock_account(10) is True


def test_lock_duration():
    """Test lock duration calculation"""
    # Progressive lockout
    assert AuthService.get_lock_duration(5) == 15
    assert AuthService.get_lock_duration(7) == 30
    assert AuthService.get_lock_duration(10) == 60


def test_sanitize_user_data():
    """Test user data sanitization"""
    user_data = {
        "id": "123",
        "username": "testuser",
        "email": "test@example.com",
        "password_hash": "hashed_password",
        "password": "plain_password",
    }

    sanitized = AuthService.sanitize_user_data(user_data)

    assert "username" in sanitized
    assert "email" in sanitized
    assert "password_hash" not in sanitized
    assert "password" not in sanitized
