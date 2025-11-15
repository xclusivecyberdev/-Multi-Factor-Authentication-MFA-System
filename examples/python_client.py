"""
Python Client Example for MFA System

This example demonstrates how to use the MFA system from a Python application or script.
"""
import requests
from typing import Optional, Dict, Any


class MFASystemClient:
    """
    Client library for the MFA System API

    Usage:
        client = MFASystemClient("http://localhost:8000")

        # Register
        user = client.register("user123", "user@example.com", "SecurePass123!")

        # Login
        token = client.login("user123", "SecurePass123!")

        # Setup TOTP
        totp_data = client.setup_totp(token)
        print(f"QR Code: {totp_data['qr_code']}")

        # Verify TOTP
        client.verify_totp(token, "123456")
    """

    def __init__(self, base_url: str = "http://localhost:8000"):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.token: Optional[str] = None

    def register(self, username: str, email: str, password: str) -> Dict[str, Any]:
        """
        Register a new user

        Args:
            username: Unique username
            email: User email address
            password: Strong password

        Returns:
            User registration data

        Raises:
            requests.HTTPError: If registration fails
        """
        response = self.session.post(
            f"{self.base_url}/auth/register",
            json={"username": username, "email": email, "password": password},
        )
        response.raise_for_status()
        return response.json()

    def login(self, username: str, password: str) -> str:
        """
        Login and get access token

        Args:
            username: Username or email
            password: User password

        Returns:
            Access token

        Raises:
            requests.HTTPError: If login fails
        """
        response = self.session.post(
            f"{self.base_url}/auth/login",
            json={"username": username, "password": password},
        )
        response.raise_for_status()
        data = response.json()

        self.token = data["access_token"]
        return self.token

    def setup_totp(self, token: Optional[str] = None) -> Dict[str, Any]:
        """
        Setup TOTP authentication

        Args:
            token: Access token (uses stored token if not provided)

        Returns:
            TOTP setup data including QR code and backup codes
        """
        token = token or self.token
        if not token:
            raise ValueError("No token available. Please login first.")

        response = self.session.post(
            f"{self.base_url}/mfa/totp/setup",
            headers={"Authorization": f"Bearer {token}"},
        )
        response.raise_for_status()
        return response.json()

    def verify_totp(self, totp_code: str, token: Optional[str] = None) -> Dict[str, Any]:
        """
        Verify TOTP code and activate MFA

        Args:
            totp_code: 6-digit TOTP code
            token: Access token (uses stored token if not provided)

        Returns:
            Verification result with new token
        """
        token = token or self.token
        if not token:
            raise ValueError("No token available. Please login first.")

        response = self.session.post(
            f"{self.base_url}/mfa/totp/verify",
            headers={"Authorization": f"Bearer {token}"},
            json={"token": totp_code},
        )
        response.raise_for_status()
        data = response.json()

        # Update token after MFA verification
        self.token = data.get("access_token", token)
        return data

    def verify_mfa_login(self, method: str, code: str) -> str:
        """
        Verify MFA challenge during login

        Args:
            method: MFA method (totp, sms, backup_code)
            code: Verification code

        Returns:
            New access token with MFA verified
        """
        if not self.token:
            raise ValueError("No pending MFA session. Please login first.")

        response = self.session.post(
            f"{self.base_url}/mfa/verify",
            json={"method": method, "code": code},
            cookies={"mfa_session": self.token},
        )
        response.raise_for_status()
        data = response.json()

        self.token = data["access_token"]
        return self.token

    def get_user_profile(self, token: Optional[str] = None) -> Dict[str, Any]:
        """
        Get current user profile

        Args:
            token: Access token (uses stored token if not provided)

        Returns:
            User profile data
        """
        token = token or self.token
        if not token:
            raise ValueError("No token available. Please login first.")

        response = self.session.get(
            f"{self.base_url}/user/profile",
            headers={"Authorization": f"Bearer {token}"},
        )
        response.raise_for_status()
        return response.json()

    def get_mfa_methods(self, token: Optional[str] = None) -> Dict[str, Any]:
        """
        Get all configured MFA methods

        Args:
            token: Access token (uses stored token if not provided)

        Returns:
            List of MFA methods
        """
        token = token or self.token
        if not token:
            raise ValueError("No token available. Please login first.")

        response = self.session.get(
            f"{self.base_url}/mfa/methods",
            headers={"Authorization": f"Bearer {token}"},
        )
        response.raise_for_status()
        return response.json()

    def setup_sms(self, phone_number: str, token: Optional[str] = None) -> Dict[str, Any]:
        """
        Setup SMS-based MFA

        Args:
            phone_number: Phone number in E.164 format
            token: Access token (uses stored token if not provided)

        Returns:
            SMS setup confirmation
        """
        token = token or self.token
        if not token:
            raise ValueError("No token available. Please login first.")

        response = self.session.post(
            f"{self.base_url}/mfa/sms/setup",
            headers={"Authorization": f"Bearer {token}"},
            json={"phone_number": phone_number},
        )
        response.raise_for_status()
        return response.json()

    def verify_sms(self, code: str, token: Optional[str] = None) -> Dict[str, Any]:
        """
        Verify SMS code

        Args:
            code: SMS verification code
            token: Access token (uses stored token if not provided)

        Returns:
            Verification result
        """
        token = token or self.token
        if not token:
            raise ValueError("No token available. Please login first.")

        response = self.session.post(
            f"{self.base_url}/mfa/sms/verify",
            headers={"Authorization": f"Bearer {token}"},
            json={"code": code},
        )
        response.raise_for_status()
        return response.json()

    def request_password_reset(self, email: str) -> Dict[str, Any]:
        """
        Request password reset

        Args:
            email: User email address

        Returns:
            Reset request confirmation
        """
        response = self.session.post(
            f"{self.base_url}/recovery/password-reset/request",
            json={"email": email},
        )
        response.raise_for_status()
        return response.json()

    def logout(self):
        """Logout and clear session"""
        if self.token:
            try:
                self.session.post(
                    f"{self.base_url}/auth/logout",
                    cookies={"mfa_session": self.token},
                )
            except requests.HTTPError:
                pass

        self.token = None
        self.session = requests.Session()


# Example usage
if __name__ == "__main__":
    # Initialize client
    client = MFASystemClient("http://localhost:8000")

    print("=== MFA System Client Example ===\n")

    # Register a new user
    print("1. Registering user...")
    try:
        user_data = client.register(
            username="demo_user",
            email="demo@example.com",
            password="SecurePass123!",
        )
        print(f"   ✓ User registered: {user_data['username']}")
    except requests.HTTPError as e:
        print(f"   ✗ Registration failed: {e}")

    # Login
    print("\n2. Logging in...")
    try:
        token = client.login("demo_user", "SecurePass123!")
        print(f"   ✓ Login successful")
    except requests.HTTPError as e:
        print(f"   ✗ Login failed: {e}")

    # Setup TOTP
    print("\n3. Setting up TOTP...")
    try:
        totp_data = client.setup_totp()
        print(f"   ✓ TOTP setup complete")
        print(f"   Secret: {totp_data['secret']}")
        print(f"   Backup codes: {len(totp_data['backup_codes'])} codes generated")
    except requests.HTTPError as e:
        print(f"   ✗ TOTP setup failed: {e}")

    # Get user profile
    print("\n4. Getting user profile...")
    try:
        profile = client.get_user_profile()
        print(f"   ✓ Profile retrieved")
        print(f"   Username: {profile['username']}")
        print(f"   MFA Enabled: {profile['mfa_enabled']}")
    except requests.HTTPError as e:
        print(f"   ✗ Failed to get profile: {e}")

    # Logout
    print("\n5. Logging out...")
    client.logout()
    print("   ✓ Logged out successfully")
