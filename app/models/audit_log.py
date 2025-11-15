"""
Audit Log model for security monitoring
"""
from sqlalchemy import Column, String, DateTime, ForeignKey, JSON, Text
from sqlalchemy.orm import relationship
from datetime import datetime
from .database import Base
import uuid


class AuditLog(Base):
    """Model for logging security-relevant events"""

    __tablename__ = "audit_logs"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id", ondelete="CASCADE"), nullable=True)

    # Event details
    event_type = Column(String, nullable=False, index=True)
    event_description = Column(Text, nullable=True)
    event_status = Column(String, nullable=False)  # success, failure, warning

    # Context
    ip_address = Column(String, nullable=True)
    user_agent = Column(String, nullable=True)
    location = Column(String, nullable=True)

    # Additional data
    metadata = Column(JSON, nullable=True)

    # Timestamp
    created_at = Column(DateTime, default=datetime.utcnow, index=True)

    # Relationships
    user = relationship("User", back_populates="audit_logs")

    def __repr__(self):
        return f"<AuditLog {self.event_type} at {self.created_at}>"
