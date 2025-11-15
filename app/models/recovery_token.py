"""
Recovery Token model for account recovery
"""
from sqlalchemy import Column, String, Boolean, DateTime, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime
from .database import Base
import uuid


class RecoveryToken(Base):
    """Model for account recovery tokens"""

    __tablename__ = "recovery_tokens"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)

    # Token (hashed)
    token_hash = Column(String, nullable=False, unique=True, index=True)

    # Token type: email_verification, password_reset, mfa_reset
    token_type = Column(String, nullable=False)

    # Status
    is_used = Column(Boolean, default=False)
    used_at = Column(DateTime, nullable=True)

    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)

    # Relationships
    user = relationship("User", back_populates="recovery_tokens")

    def __repr__(self):
        return f"<RecoveryToken {self.token_type} for user {self.user_id}>"
