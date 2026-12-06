import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.main import app
from app.models import Base, AuditLog
from app.security import get_db

SQLALCHEMY_TEST_URL = "sqlite:///./test_trustvault.db"
engine = create_engine(SQLALCHEMY_TEST_URL, connect_args={"check_same_thread": False})
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = override_get_db


@pytest.fixture(autouse=True)
def setup_database():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


def register_and_login(email: str, password: str = "StrongPass123!") -> TestClient:
    client = TestClient(app)
    res = client.post("/api/signup", data={"email": email, "password": password}, follow_redirects=False)
    assert res.status_code == 302
    return client


def upload_sample_doc(client: TestClient, filename: str = "secret.txt", content: bytes = b"Top Secret Data") -> str:
    res = client.post(
        "/api/documents/upload",
        files={"file": (filename, content, "text/plain")},
        follow_redirects=False,
    )
    assert res.status_code == 302
    dashboard = client.get("/dashboard").text
    marker = "ID: "
    start = dashboard.index(marker) + len(marker)
    end = dashboard.index("</p>", start)
    return dashboard[start:end].strip()


def test_g1_private_by_default():
    alice = register_and_login("alice@corp.com")
    bob = register_and_login("bob@corp.com")

    doc_id = upload_sample_doc(alice)

    # Bob cannot view or download without an explicit share
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403


def test_g2_immediate_revocation():
    alice = register_and_login("alice@corp.com")
    bob = register_and_login("bob@corp.com")
    doc_id = upload_sample_doc(alice)

    # Grant view access
    alice.post(
        f"/api/documents/{doc_id}/share",
        data={"target_email": "bob@corp.com", "permission": "view"},
        follow_redirects=False,
    )
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 200

    # Extract Bob's user_id from revoke form action in Alice's dashboard
    dash = alice.get("/dashboard").text
    prefix = f"/api/documents/{doc_id}/revoke/"
    start = dash.index(prefix) + len(prefix)
    end = dash.index('"', start)
    bob_id = dash[start:end]

    # Revoke access and verify immediate 403
    revoke_res = alice.post(f"/api/documents/{doc_id}/revoke/{bob_id}", follow_redirects=False)
    assert revoke_res.status_code == 302
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 403


def test_g3_view_vs_download_permission_enforcement():
    alice = register_and_login("alice@corp.com")
    bob = register_and_login("bob@corp.com")
    doc_id = upload_sample_doc(alice)

    # Grant view-only access
    alice.post(
        f"/api/documents/{doc_id}/share",
        data={"target_email": "bob@corp.com", "permission": "view"},
        follow_redirects=False,
    )

    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 200
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403


def test_g4_owner_only_management():
    alice = register_and_login("alice@corp.com")
    bob = register_and_login("bob@corp.com")
    charlie = register_and_login("charlie@corp.com")
    doc_id = upload_sample_doc(alice)

    # Grant Bob download access, then verify Bob still cannot re-share, delete, or view audit logs
    alice.post(
        f"/api/documents/{doc_id}/share",
        data={"target_email": "bob@corp.com", "permission": "download"},
        follow_redirects=False,
    )

    assert bob.post(
        f"/api/documents/{doc_id}/share",
        data={"target_email": "charlie@corp.com", "permission": "view"},
    ).status_code == 403
    assert bob.post(f"/api/documents/{doc_id}/delete").status_code == 403
    assert bob.get(f"/documents/{doc_id}/audit").status_code == 403


def test_g5_tamper_evident_audit_hash_chain():
    alice = register_and_login("alice@corp.com")
    doc_id = upload_sample_doc(alice)

    # Chain should verify clean initially
    audit_html = alice.get(f"/documents/{doc_id}/audit").text
    assert "SHA-256 Chain Verified" in audit_html

    # Tamper directly with an audit log row in SQLite
    db = TestingSessionLocal()
    log_entry = db.query(AuditLog).first()
    log_entry.details = "Tampered audit message"
    db.commit()
    db.close()

    # Audit page must detect the broken SHA-256 chain
    tampered_html = alice.get(f"/documents/{doc_id}/audit").text
    assert "TAMPER ALERT" in tampered_html