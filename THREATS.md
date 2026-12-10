# TrustVault — Threat Model & Security Architecture

## Security Guarantees (G1–G5)
- **G1 (Private by Default):** Every uploaded document is bound strictly to owner_id with zero default shares. All /view and /download endpoints fail closed (403 Forbidden) without an active ownership or share record.
- **G2 (Immediate Revocation):** Access checks query document_shares synchronously on every HTTP request; revoking a share invalidates access immediately on the next request.
- **G3 (Granular Permissions):** Enforces view vs. download tiers server-side, rejecting /download calls (403 Forbidden + ACCESS_DENIED audit log) when a user only has view access.
- **G4 (Owner-Only Management):** Only doc.owner_id can share, revoke, delete, or view audit trails.
- **G5 (Tamper-Evident Audit Trail):** Events are chained via SHA-256 hashes from GENESIS and verified on every audit read.
