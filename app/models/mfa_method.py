"""
MFA Method model for storing different authentication methods
"""
from sqlalchemy import Column, String, Boolean, DateTime, ForeignKey, Text, JSON
from sqlalchemy.orm import relationship
from datetime import datetime
from .database import Base
import uuid


class MFAMethod(Base):
    """Model for storing MFA methods (TOTP, SMS, Biometric, etc.)"""

    __tablename__ = "mfa_methods"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)

    # Method type: totp, sms, biometric, email
    method_type = Column(String, nullable=False)

    # Method-specific data (encrypted)
    secret_key = Column(Text, nullable=True)  # For TOTP
    phone_number = Column(String, nullable=True)  # For SMS
    biometric_public_key = Column(Text, nullable=True)  # For biometric

    # Method settings
    is_primary = Column(Boolean, default=False)
    is_active = Column(Boolean, default=True)
    is_verified = Column(Boolean, default=False)

    # Usage tracking
    last_used = Column(DateTime, nullable=True)
    use_count = Column(String, default="0")

    # Additional metadata
    device_info = Column(JSON, nullable=True)
    device_name = Column(String, nullable=True)

    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    # Relationships
    user = relationship("User", back_populates="mfa_methods")

    def __repr__(self):
        return f"<MFAMethod {self.method_type} for user {self.user_id}>"
