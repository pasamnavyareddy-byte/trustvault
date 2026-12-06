import os
from fastapi import Request, HTTPException, Depends
from passlib.context import CryptContext
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from sqlalchemy.orm import Session
from app.models import SessionLocal, User, Document, DocumentShare, record_audit_event

SECRET_KEY = os.getenv("SECRET_KEY", "change-this-secret-key-in-production-trustvault-2026")
SESSION_COOKIE_NAME = "trustvault_session"
SESSION_MAX_AGE = 60 * 60 * 24 * 7  # 7 days

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
serializer = URLSafeTimedSerializer(SECRET_KEY)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


def create_session_token(user_id: str) -> str:
    return serializer.dumps({"user_id": user_id})


def decode_session_token(token: str) -> str | None:
    try:
        data = serializer.loads(token, max_age=SESSION_MAX_AGE)
        return data.get("user_id")
    except (BadSignature, SignatureExpired):
        return None


def get_current_user(request: Request, db: Session = Depends(get_db)) -> User:
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated")

    user_id = decode_session_token(token)
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid or expired session")

    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user


def require_document_access(
    doc_id: str,
    required_permission: str,  # "view" or "download"
    user: User,
    db: Session,
) -> Document:
    """
    Enforces G1 (no unauthorized access), G2 (immediate revocation), and G3 (permission levels).
    """
    doc = db.query(Document).filter(Document.id == doc_id).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found")

    # Owner always has full access
    if doc.owner_id == user.id:
        return doc

    # Check active share record
    share = (
        db.query(DocumentShare)
        .filter(DocumentShare.document_id == doc_id, DocumentShare.user_id == user.id)
        .first()
    )
    if not share:
        record_audit_event(
            db, user.id, user.email, "ACCESS_DENIED", doc_id,
            f"Blocked unauthorized {required_permission} attempt"
        )
        raise HTTPException(status_code=403, detail="Access denied")

    # G3: Viewers cannot download
    if required_permission == "download" and share.permission != "download":
        record_audit_event(
            db, user.id, user.email, "ACCESS_DENIED", doc_id,
            "Blocked download attempt by view-only user"
        )
        raise HTTPException(status_code=403, detail="Download permission required")

    return doc


def require_document_owner(doc_id: str, user: User, db: Session) -> Document:
    """
    Enforces G4: Only the document owner (or an admin) can share, revoke, delete, or inspect audit logs.
    """
    doc = db.query(Document).filter(Document.id == doc_id).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found")

    if doc.owner_id != user.id and not user.is_admin:
        record_audit_event(
            db, user.id, user.email, "ACCESS_DENIED", doc_id,
            "Blocked non-owner management attempt"
        )
        raise HTTPException(status_code=403, detail="Only the document owner can perform this action")

    return doc