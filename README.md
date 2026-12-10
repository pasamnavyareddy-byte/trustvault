# TrustVault

Zero-trust confidential document sharing service built with FastAPI, SQLAlchemy, and SHA-256 tamper-evident audit logging.

## Security Guarantees (G1-G5)
- **G1 Private by Default:** Documents are accessible only to their owner unless explicitly shared.
- **G2 Immediate Revocation:** Revoking access takes effect immediately on the next request.
- **G3 Granular Permissions:** Enforces View-Only vs. Download permissions server-side.
- **G4 Owner-Only Management:** Only the document owner can share, revoke, delete, or view audit trails.
- **G5 Tamper-Evident Audit Trail:** All actions are chained with SHA-256 hashes and verified on read.

## Quick Start
```bash
pip install -r requirements.txt
uvicorn app.main:app --reload
pytest
```
