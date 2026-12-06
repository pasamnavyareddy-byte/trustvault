import os
import shutil
from pathlib import Path
from fastapi import FastAPI, Request, Form, UploadFile, File, Depends, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, FileResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.models import (
    Base,
    engine,
    User,
    Document,
    DocumentShare,
    AuditLog,
    generate_uuid,
    record_audit_event,
    compute_audit_hash,
)
from app.security import (
    get_db,
    hash_password,
    verify_password,
    create_session_token,
    get_current_user,
    require_document_access,
    require_document_owner,
    SESSION_COOKIE_NAME,
    SESSION_MAX_AGE,
)

Base.metadata.create_all(bind=engine)

UPLOAD_DIR = Path(os.getenv("UPLOAD_DIR", "uploads"))
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="TrustVault")
templates = Jinja2Templates(directory="app/templates")


def get_optional_user(request: Request, db: Session = Depends(get_db)) -> User | None:
    try:
        return get_current_user(request, db)
    except HTTPException:
        return None


# --- AUTHENTICATION (Server-Side Sessions) ---

@app.get("/", response_class=HTMLResponse)
def home(request: Request, user: User | None = Depends(get_optional_user)):
    if user:
        return RedirectResponse(url="/dashboard", status_code=302)
    return templates.TemplateResponse(request, "auth.html", {"error": None})


@app.post("/api/signup")
def signup(
    email: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    normalized_email = email.strip().lower()
    if db.query(User).filter(User.email == normalized_email).first():
        raise HTTPException(status_code=400, detail="Email already registered")

    user = User(email=normalized_email, password_hash=hash_password(password))
    db.add(user)
    db.commit()
    db.refresh(user)

    record_audit_event(db, user.id, user.email, "SIGNUP", details="Account created")
    token = create_session_token(user.id)

    response = RedirectResponse(url="/dashboard", status_code=302)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=SESSION_MAX_AGE,
    )
    return response


@app.post("/api/login")
def login(
    email: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    normalized_email = email.strip().lower()
    user = db.query(User).filter(User.email == normalized_email).first()
    if not user or not verify_password(password, user.password_hash):
        record_audit_event(db, None, normalized_email, "LOGIN_FAILED", details="Invalid credentials")
        raise HTTPException(status_code=401, detail="Invalid email or password")

    record_audit_event(db, user.id, user.email, "LOGIN", details="User signed in")
    token = create_session_token(user.id)

    response = RedirectResponse(url="/dashboard", status_code=302)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=SESSION_MAX_AGE,
    )
    return response


@app.post("/api/logout")
def logout():
    response = RedirectResponse(url="/", status_code=302)
    response.delete_cookie(SESSION_COOKIE_NAME)
    return response


# --- DASHBOARD ("My Documents") ---

@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    owned_docs = db.query(Document).filter(Document.owner_id == user.id).order_by(Document.created_at.desc()).all()
    shared_records = db.query(DocumentShare).filter(DocumentShare.user_id == user.id).all()
    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "user": user,
            "owned_docs": owned_docs,
            "shared_records": shared_records,
        },
    )


# --- UPLOAD (Private by Default) ---

@app.post("/api/documents/upload")
def upload_document(
    file: UploadFile = File(...),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc_id = generate_uuid()
    safe_ext = Path(file.filename).suffix
    stored_path = UPLOAD_DIR / f"{doc_id}{safe_ext}"

    with stored_path.open("wb") as buffer:
        shutil.copyfileobj(file.file, buffer)

    doc = Document(
        id=doc_id,
        owner_id=user.id,
        filename=file.filename,
        stored_path=str(stored_path),
        content_type=file.content_type or "application/octet-stream",
    )
    db.add(doc)
    db.commit()

    record_audit_event(db, user.id, user.email, "UPLOAD", doc.id, f"Uploaded {doc.filename}")
    return RedirectResponse(url="/dashboard", status_code=302)


# --- SHARE & REVOKE (Enforces G2 & G4: Owner-Only + Immediate Revocation) ---

@app.post("/api/documents/{doc_id}/share")
def share_document(
    doc_id: str,
    target_email: str = Form(...),
    permission: str = Form(...),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = require_document_owner(doc_id, user, db)

    if permission not in ("view", "download"):
        raise HTTPException(status_code=400, detail="Permission must be 'view' or 'download'")

    target_user = db.query(User).filter(User.email == target_email.strip().lower()).first()
    if not target_user:
        raise HTTPException(status_code=404, detail="Target user not found")
    if target_user.id == user.id:
        raise HTTPException(status_code=400, detail="Cannot share document with yourself")

    existing = (
        db.query(DocumentShare)
        .filter(DocumentShare.document_id == doc_id, DocumentShare.user_id == target_user.id)
        .first()
    )
    if existing:
        existing.permission = permission
    else:
        db.add(DocumentShare(document_id=doc_id, user_id=target_user.id, permission=permission))

    db.commit()
    record_audit_event(
        db, user.id, user.email, "SHARE", doc.id,
        f"Shared with {target_user.email} ({permission})"
    )
    return RedirectResponse(url="/dashboard", status_code=302)


@app.post("/api/documents/{doc_id}/revoke/{target_user_id}")
def revoke_access(
    doc_id: str,
    target_user_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = require_document_owner(doc_id, user, db)

    share = (
        db.query(DocumentShare)
        .filter(DocumentShare.document_id == doc_id, DocumentShare.user_id == target_user_id)
        .first()
    )
    if not share:
        raise HTTPException(status_code=404, detail="Share record not found")

    target_email = share.user.email
    db.delete(share)
    db.commit()

    record_audit_event(db, user.id, user.email, "REVOKE", doc.id, f"Revoked access for {target_email}")
    return RedirectResponse(url="/dashboard", status_code=302)


@app.post("/api/documents/{doc_id}/delete")
def delete_document(
    doc_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = require_document_owner(doc_id, user, db)
    file_path = Path(doc.stored_path)
    if file_path.exists():
        file_path.unlink()

    db.delete(doc)
    db.commit()
    record_audit_event(db, user.id, user.email, "DELETE", doc_id, f"Deleted {doc.filename}")
    return RedirectResponse(url="/dashboard", status_code=302)


# --- ACCESS: VIEW vs DOWNLOAD (Enforces G1, G2, G3) ---

@app.get("/api/documents/{doc_id}/view")
def view_document(
    doc_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = require_document_access(doc_id, "view", user, db)
    record_audit_event(db, user.id, user.email, "VIEW", doc.id, f"Viewed {doc.filename}")

    return FileResponse(
        path=doc.stored_path,
        media_type=doc.content_type,
        headers={"Content-Disposition": f'inline; filename="{doc.filename}"'},
    )


@app.get("/api/documents/{doc_id}/download")
def download_document(
    doc_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = require_document_access(doc_id, "download", user, db)
    record_audit_event(db, user.id, user.email, "DOWNLOAD", doc.id, f"Downloaded {doc.filename}")

    return FileResponse(
        path=doc.stored_path,
        media_type="application/octet-stream",
        filename=doc.filename,
    )


# --- TAMPER-EVIDENT AUDIT TRAIL (Enforces G4 & G5: Append-Only + Hash Chain Verification) ---

@app.get("/documents/{doc_id}/audit", response_class=HTMLResponse)
def view_audit_trail(
    request: Request,
    doc_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = require_document_owner(doc_id, user, db)

    # Verify the entire global SHA-256 hash chain to detect any DB tampering
    all_logs = db.query(AuditLog).order_by(AuditLog.timestamp.asc()).all()
    chain_valid = True
    expected_prev = "GENESIS"
    for entry in all_logs:
        recomputed = compute_audit_hash(
            expected_prev, entry.actor_email, entry.action, entry.document_id, entry.details, entry.timestamp
        )
        if entry.prev_hash != expected_prev or entry.entry_hash != recomputed:
            chain_valid = False
            break
        expected_prev = entry.entry_hash

    doc_logs = [entry for entry in all_logs if entry.document_id == doc_id]
    return templates.TemplateResponse(
        request,
        "audit.html",
        {
            "user": user,
            "doc": doc,
            "logs": reversed(doc_logs),
            "chain_valid": chain_valid,
        },
    )