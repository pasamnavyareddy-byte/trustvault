# TrustVault — Engineering & AI Collaboration Log

- **Architecture:** Built a zero-trust document vault using FastAPI, SQLAlchemy, and server-side Jinja2 templates with per-request authorization (require_document_access, require_document_owner).
- **Audit Integrity:** Implemented append-only SHA-256 hash chaining across AuditLog entries with full-chain verification on /documents/{doc_id}/audit.
- **Verification:** Resolved Starlette TemplateResponse argument ordering, verified multi-user flows (alice@test.com / bob@test.com), and validated all 5 guarantees in tests/test_security.py.
