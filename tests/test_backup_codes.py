"""
Tests for backup codes service
"""
import pytest
from app.services.backup_codes_service import BackupCodesService


def test_generate_code():
    """Test single code generation"""
    code = BackupCodesService.generate_code()

    assert isinstance(code, str)
    assert len(code) == 8
    # Should be alphanumeric without ambiguous characters
    assert code.isalnum()
    # Should not contain ambiguous characters
    for char in "01OIL":
        assert char not in code


def test_generate_codes():
    """Test multiple codes generation"""
    codes = BackupCodesService.generate_codes(10)

    assert len(codes) == 10
    # All codes should be unique
    assert len(set(codes)) == 10

    # All codes should be valid
    for code in codes:
        assert isinstance(code, str)
        assert len(code) == 8


def test_format_code():
    """Test code formatting"""
    code = "ABCDEFGH"
    formatted = BackupCodesService.format_code(code)

    assert formatted == "ABCD-EFGH"


def test_hash_code():
    """Test code hashing"""
    code = "TESTCODE"
    hashed = BackupCodesService.hash_code(code)

    assert hashed != code
    assert len(hashed) > 0
    assert hashed.startswith("$2b$")  # bcrypt identifier


def test_verify_code():
    """Test code verification"""
    code = "TESTCODE"
    hashed = BackupCodesService.hash_code(code)

    # Correct code
    assert BackupCodesService.verify_code(code, hashed) is True

    # Incorrect code
    assert BackupCodesService.verify_code("WRONGCODE", hashed) is False


def test_validate_code_format():
    """Test code format validation"""
    # Valid formats
    assert BackupCodesService.validate_code_format("ABCDEFGH") is True
    assert BackupCodesService.validate_code_format("ABCD-EFGH") is True

    # Invalid formats
    assert BackupCodesService.validate_code_format("ABCDEFG") is False  # Too short
    assert BackupCodesService.validate_code_format("ABCDEFGHI") is False  # Too long
    assert BackupCodesService.validate_code_format("") is False  # Empty


def test_generate_formatted_codes():
    """Test generating codes with all formats"""
    codes_data = BackupCodesService.generate_formatted_codes(5)

    assert len(codes_data) == 5

    for code_data in codes_data:
        assert "code" in code_data
        assert "formatted" in code_data
        assert "hash" in code_data

        # Verify formatted version
        assert "-" in code_data["formatted"]

        # Verify hash can verify the code
        assert BackupCodesService.verify_code(code_data["code"], code_data["hash"]) is True
