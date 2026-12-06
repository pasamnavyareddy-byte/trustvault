import os
import uuid
import hashlib
from datetime import datetime, timezone
from sqlalchemy import create_engine, Column, String, Boolean, DateTime, ForeignKey, UniqueConstraint, Text
from sqlalchemy.orm import declarative_base, sessionmaker, relationship

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./trustvault.db")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def generate_uuid() -> str:
    return str(uuid.uuid4())


class User(Base):
    __tablename__ = "users"

    id = Column(String, primary_key=True, default=generate_uuid)
    email = Column(String, unique=True, index=True, nullable=False)
    password_hash = Column(String, nullable=False)
    is_admin = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)


class Document(Base):
    __tablename__ = "documents"

    id = Column(String, primary_key=True, default=generate_uuid)
    owner_id = Column(String, ForeignKey("users.id"), nullable=False)
    filename = Column(String, nullable=False)
    stored_path = Column(String, nullable=False)
    content_type = Column(String, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)

    owner = relationship("User")
    shares = relationship("DocumentShare", back_populates="document", cascade="all, delete-orphan")


class DocumentShare(Base):
    __tablename__ = "document_shares"

    id = Column(String, primary_key=True, default=generate_uuid)
    document_id = Column(String, ForeignKey("documents.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(String, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    permission = Column(String, nullable=False)  # "view" or "download"
    granted_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)

    document = relationship("Document", back_populates="shares")
    user = relationship("User")

    __table_args__ = (UniqueConstraint("document_id", "user_id", name="uq_doc_user_share"),)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(String, primary_key=True, default=generate_uuid)
    actor_id = Column(String, nullable=True)
    actor_email = Column(String, nullable=False)
    action = Column(String, nullable=False)  # LOGIN, UPLOAD, SHARE, REVOKE, VIEW, DOWNLOAD, DELETE, ACCESS_DENIED
    document_id = Column(String, nullable=True)
    details = Column(Text, nullable=True)
    timestamp = Column(String, nullable=False)
    prev_hash = Column(String, nullable=False)
    entry_hash = Column(String, nullable=False)


def compute_audit_hash(prev_hash: str, actor_email: str, action: str, document_id: str, details: str, timestamp: str) -> str:
    payload = f"{prev_hash}|{actor_email}|{action}|{document_id or ''}|{details or ''}|{timestamp}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def record_audit_event(db, actor_id: str, actor_email: str, action: str, document_id: str = None, details: str = None):
    last_entry = db.query(AuditLog).order_by(AuditLog.timestamp.desc()).first()
    prev_hash = last_entry.entry_hash if last_entry else "GENESIS"
    ts = datetime.now(timezone.utc).isoformat()
    entry_hash = compute_audit_hash(prev_hash, actor_email, action, document_id, details, ts)

    log = AuditLog(
        actor_id=actor_id,
        actor_email=actor_email,
        action=action,
        document_id=document_id,
        details=details,
        timestamp=ts,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(log)
    db.commit()
    return log