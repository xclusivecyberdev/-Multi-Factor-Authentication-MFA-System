"""
Session management service with secure cookies and Redis support
"""
import secrets
from typing import Optional, Dict, Any
from datetime import datetime, timedelta
from jose import jwt, JWTError
from config.settings import settings
import json
import logging

logger = logging.getLogger(__name__)


class SessionService:
    """Service for managing user sessions"""

    @staticmethod
    def generate_session_token() -> str:
        """
        Generate a secure session token

        Returns:
            Random session token
        """
        return secrets.token_urlsafe(32)

    @staticmethod
    def generate_refresh_token() -> str:
        """
        Generate a secure refresh token

        Returns:
            Random refresh token
        """
        return secrets.token_urlsafe(32)

    @staticmethod
    def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
        """
        Create JWT access token

        Args:
            data: Data to encode in token
            expires_delta: Token expiration time

        Returns:
            JWT token string
        """
        to_encode = data.copy()

        if expires_delta:
            expire = datetime.utcnow() + expires_delta
        else:
            expire = datetime.utcnow() + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)

        to_encode.update({"exp": expire, "iat": datetime.utcnow()})

        encoded_jwt = jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
        return encoded_jwt

    @staticmethod
    def decode_access_token(token: str) -> Optional[Dict[str, Any]]:
        """
        Decode and verify JWT access token

        Args:
            token: JWT token to decode

        Returns:
            Decoded token data or None if invalid
        """
        try:
            payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
            return payload
        except JWTError as e:
            logger.warning(f"Failed to decode token: {e}")
            return None

    @staticmethod
    def create_session_data(
        user_id: str,
        username: str,
        mfa_verified: bool = False,
        mfa_method: Optional[str] = None,
        metadata: Optional[dict] = None,
    ) -> dict:
        """
        Create session data structure

        Args:
            user_id: User ID
            username: Username
            mfa_verified: Whether MFA has been verified
            mfa_method: MFA method used
            metadata: Additional session metadata

        Returns:
            Session data dictionary
        """
        return {
            "user_id": user_id,
            "username": username,
            "mfa_verified": mfa_verified,
            "mfa_method": mfa_method,
            "created_at": datetime.utcnow().isoformat(),
            "last_activity": datetime.utcnow().isoformat(),
            "metadata": metadata or {},
        }

    @staticmethod
    def get_cookie_settings() -> dict:
        """
        Get secure cookie settings

        Returns:
            Cookie configuration dictionary
        """
        return {
            "key": settings.SESSION_COOKIE_NAME,
            "httponly": settings.SESSION_COOKIE_HTTPONLY,
            "secure": settings.SESSION_COOKIE_SECURE,
            "samesite": settings.SESSION_COOKIE_SAMESITE,
            "max_age": settings.SESSION_MAX_AGE,
        }

    @staticmethod
    def is_session_expired(created_at: str) -> bool:
        """
        Check if session has expired

        Args:
            created_at: Session creation timestamp (ISO format)

        Returns:
            True if expired, False otherwise
        """
        try:
            created = datetime.fromisoformat(created_at)
            expiry = created + timedelta(seconds=settings.SESSION_MAX_AGE)
            return datetime.utcnow() > expiry
        except Exception:
            return True

    @staticmethod
    def update_last_activity(session_data: dict) -> dict:
        """
        Update session's last activity timestamp

        Args:
            session_data: Session data dictionary

        Returns:
            Updated session data
        """
        session_data["last_activity"] = datetime.utcnow().isoformat()
        return session_data

    @staticmethod
    def validate_session_token(token: str) -> bool:
        """
        Validate session token format

        Args:
            token: Session token to validate

        Returns:
            True if format is valid
        """
        # Basic validation - check if it's a valid URL-safe base64 string
        try:
            return len(token) >= 32 and token.replace("-", "").replace("_", "").isalnum()
        except Exception:
            return False


class RedisSessionStore:
    """
    Redis-based session store (optional, for scalability)
    Falls back to in-memory if Redis is not available
    """

    def __init__(self):
        """Initialize Redis connection if available"""
        self.redis_client = None
        self._memory_store = {}  # Fallback in-memory store

        try:
            import redis

            self.redis_client = redis.from_url(
                settings.REDIS_URL, decode_responses=True
            )
            # Test connection
            self.redis_client.ping()
            logger.info("Connected to Redis for session storage")
        except Exception as e:
            logger.warning(f"Redis not available, using in-memory session store: {e}")

    async def set_session(self, session_id: str, data: dict, ttl: int = None):
        """
        Store session data

        Args:
            session_id: Session identifier
            data: Session data
            ttl: Time to live in seconds
        """
        if ttl is None:
            ttl = settings.SESSION_MAX_AGE

        key = f"{settings.REDIS_SESSION_PREFIX}{session_id}"
        serialized = json.dumps(data)

        if self.redis_client:
            try:
                self.redis_client.setex(key, ttl, serialized)
            except Exception as e:
                logger.error(f"Failed to store session in Redis: {e}")
                self._memory_store[key] = (data, datetime.utcnow() + timedelta(seconds=ttl))
        else:
            self._memory_store[key] = (data, datetime.utcnow() + timedelta(seconds=ttl))

    async def get_session(self, session_id: str) -> Optional[dict]:
        """
        Retrieve session data

        Args:
            session_id: Session identifier

        Returns:
            Session data or None
        """
        key = f"{settings.REDIS_SESSION_PREFIX}{session_id}"

        if self.redis_client:
            try:
                data = self.redis_client.get(key)
                if data:
                    return json.loads(data)
            except Exception as e:
                logger.error(f"Failed to retrieve session from Redis: {e}")

        # Fallback to memory store
        if key in self._memory_store:
            data, expiry = self._memory_store[key]
            if datetime.utcnow() < expiry:
                return data
            else:
                del self._memory_store[key]

        return None

    async def delete_session(self, session_id: str):
        """
        Delete session data

        Args:
            session_id: Session identifier
        """
        key = f"{settings.REDIS_SESSION_PREFIX}{session_id}"

        if self.redis_client:
            try:
                self.redis_client.delete(key)
            except Exception as e:
                logger.error(f"Failed to delete session from Redis: {e}")

        if key in self._memory_store:
            del self._memory_store[key]

    async def cleanup_expired_sessions(self):
        """Clean up expired sessions from memory store"""
        if not self.redis_client:
            # Only needed for memory store
            current_time = datetime.utcnow()
            expired_keys = [
                key
                for key, (_, expiry) in self._memory_store.items()
                if current_time >= expiry
            ]
            for key in expired_keys:
                del self._memory_store[key]
