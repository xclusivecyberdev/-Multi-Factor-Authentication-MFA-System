"""
FastAPI Integration Example

This example shows how to integrate the MFA system into an existing FastAPI application.
"""
from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import HTTPBearer
import httpx
from typing import Optional

# Your existing FastAPI app
app = FastAPI(title="My Application with MFA")

# MFA API base URL (adjust based on your deployment)
MFA_API_URL = "http://localhost:8000"

security = HTTPBearer()


class MFAClient:
    """Client for interacting with the MFA system"""

    def __init__(self, base_url: str = MFA_API_URL):
        self.base_url = base_url
        self.client = httpx.AsyncClient()

    async def register_user(self, username: str, email: str, password: str) -> dict:
        """Register a new user"""
        response = await self.client.post(
            f"{self.base_url}/auth/register",
            json={"username": username, "email": email, "password": password},
        )
        response.raise_for_status()
        return response.json()

    async def login_user(self, username: str, password: str) -> dict:
        """Login user"""
        response = await self.client.post(
            f"{self.base_url}/auth/login",
            json={"username": username, "password": password},
        )
        response.raise_for_status()
        return response.json()

    async def verify_token(self, token: str) -> Optional[dict]:
        """Verify JWT token"""
        try:
            response = await self.client.get(
                f"{self.base_url}/auth/validate",
                cookies={"mfa_session": token},
            )
            response.raise_for_status()
            return response.json()
        except httpx.HTTPError:
            return None

    async def setup_totp(self, token: str) -> dict:
        """Setup TOTP for user"""
        response = await self.client.post(
            f"{self.base_url}/mfa/totp/setup",
            headers={"Authorization": f"Bearer {token}"},
        )
        response.raise_for_status()
        return response.json()

    async def verify_totp(self, token: str, totp_code: str) -> dict:
        """Verify TOTP code"""
        response = await self.client.post(
            f"{self.base_url}/mfa/totp/verify",
            headers={"Authorization": f"Bearer {token}"},
            json={"token": totp_code},
        )
        response.raise_for_status()
        return response.json()


# Initialize MFA client
mfa_client = MFAClient()


# Dependency for protected routes
async def get_current_user(credentials = Depends(security)):
    """
    Dependency to verify user authentication via MFA system
    """
    token = credentials.credentials

    # Verify token with MFA system
    user_data = await mfa_client.verify_token(token)

    if not user_data or not user_data.get("valid"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return user_data


# Example routes
@app.post("/signup")
async def signup(username: str, email: str, password: str):
    """
    User signup with MFA system integration
    """
    try:
        result = await mfa_client.register_user(username, email, password)
        return {"message": "User registered successfully", "user": result}
    except httpx.HTTPError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/signin")
async def signin(username: str, password: str):
    """
    User signin with MFA system integration
    """
    try:
        result = await mfa_client.login_user(username, password)

        if result.get("requires_mfa"):
            return {
                "message": "MFA verification required",
                "temp_token": result["access_token"],
                "requires_mfa": True,
            }

        return {
            "message": "Login successful",
            "access_token": result["access_token"],
            "user": {
                "id": result["user_id"],
                "username": result["username"],
            },
        }
    except httpx.HTTPError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/protected-resource")
async def protected_resource(current_user = Depends(get_current_user)):
    """
    Example protected route that requires authentication
    """
    return {
        "message": "Access granted to protected resource",
        "user": current_user,
    }


@app.post("/enable-mfa")
async def enable_mfa(current_user = Depends(get_current_user)):
    """
    Enable MFA for current user
    """
    token = current_user.get("access_token")

    try:
        result = await mfa_client.setup_totp(token)
        return {
            "message": "Scan QR code with authenticator app",
            "qr_code": result["qr_code"],
            "secret": result["secret"],
            "backup_codes": result["backup_codes"],
        }
    except httpx.HTTPError as e:
        raise HTTPException(status_code=400, detail=str(e))


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8001)
