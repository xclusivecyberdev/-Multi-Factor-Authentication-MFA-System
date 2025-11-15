"""
Backup Code model for account recovery
"""
from sqlalchemy import Column, String, Boolean, DateTime, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime
from .database import Base
import uuid


class BackupCode(Base):
    """Model for storing backup recovery codes"""

    __tablename__ = "backup_codes"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)

    # Code (hashed for security)
    code_hash = Column(String, nullable=False, unique=True)

    # Status
    is_used = Column(Boolean, default=False)
    used_at = Column(DateTime, nullable=True)

    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=True)

    # Relationships
    user = relationship("User", back_populates="backup_codes")

    def __repr__(self):
        return f"<BackupCode for user {self.user_id}>"
