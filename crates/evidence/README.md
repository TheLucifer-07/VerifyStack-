# `vs-evidence` (`crates/evidence`)

**Status:** Rule canonicalization & SHA-256 hashing Implemented & Validated (`W02.2`); manifest export & pilot KMS signing deferred to `W06` / `W11`.

- **Modules:** `canonical.rs` (RFC 8785 JCS via `serde_json_canonicalizer`, rejecting floating-point values in canonical artifacts), `hash.rs` (lowercase 64-hex SHA-256 digests via `sha2` + `hex`).
- **Tests:** Golden RFC 8785 vectors (including UTF-16 key ordering), `TI-001` canonical digest vector, and `proptest` order-invariance properties.
