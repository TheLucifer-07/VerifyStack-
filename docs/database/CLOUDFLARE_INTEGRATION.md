# Cloudflare Integration & Network Boundary Analysis (W05)

- **Status:** Architecture Boundary Documented (No Cloudflare Resources Provisioned in W05)
- **Authoritative Persistence Path:** `Rust Axum (vs-api) -> SQLx (tls-rustls) -> PostgreSQL`

## 1. Role Evaluation

Cloudflare is evaluated strictly as an optional future **edge DNS, WAF, HTTPS edge proxy, rate-limiting, or static frontend delivery layer** — **not** as part of the primary W05 persistence architecture or as a replacement for PostgreSQL or AWS infrastructure.

| Cloudflare Capability | Applicability to VerifyStack | W05 Decision |
|---|---|---|
| **DNS & Authoritative Edge Routing** | Potential public DNS / WAF / DDoS protection in front of public API/UI origins | Allowed as optional future edge layer (`W07–W11`), outside core DB path. |
| **Static Frontend Delivery (Pages / CDN)** | Future React/Vite W07 SPA bundle delivery if decoupled from AWS S3/CloudFront | Future option only; AWS CloudFront/S3 remains baseline architecture. |
| **Rate Limiting & Bot/Abuse Shielding** | Additional edge volumetric throttling before requests hit `vs-api` | Complementary defense only; application auth & CI rate limiting remain mandatory in `vs-api`. |
| **Cloudflare D1** | SQLite edge database | **Rejected.** Forbidden by locked stack (`PostgreSQL + SQLx`). |
| **Cloudflare Workers / KV / Durable Objects** | Edge compute / cache / state | **Rejected** for backend/persistence (`vs-api` + PostgreSQL remain authoritative). |
| **Cloudflare Hyperdrive** | Edge PostgreSQL connection proxy | **Not used in W05.** Direct `SQLx -> PostgreSQL` (`RDS` or `Supabase`) avoids pooling ambiguity. |

## 2. Database Connection Path

Cloudflare sits **outside** the persistence path:

```text
Internet Client ──(Optional Future Cloudflare WAF/DNS)──▶ AWS ALB / Public Listener (vs-api :8080)
                                                               │
                                                               ▼ SQLx (PgPool + verify-full TLS)
                                                        PostgreSQL (Local / Supabase / RDS)

Internal VPC / Private Subnet ONLY:
vs-runner ──(mTLS / Runner Secret, Internal Listener :8082)──▶ vs-api (NEVER public Cloudflare)
```

- `vs-api` connects directly to PostgreSQL over TLS (`verify-full`) using SQLx.
- Cloudflare **never** sits between `vs-api` and Amazon RDS or Supabase PostgreSQL in W05.

## 3. Security Prohibitions for Future Cloudflare Adoption

If Cloudflare is later placed in front of public VerifyStack endpoints, operators MUST enforce:
1. **Zero Caching of Authenticated / Tenant Data:** Configure `Cache-Control: no-store` and Cloudflare Cache Rules (`Bypass Cache`) for `/v1/*`, `/readyz`, `/healthz`, auth headers, and verification results. Never cache RBAC decisions or tenant responses at the edge.
2. **Internal Runner API Isolation:** `/internal/v1/*` routes (`vs-api` internal listener `INTERNAL_BIND`) MUST remain unreachable from public DNS and public Cloudflare proxy records.
3. **Hyperdrive Restrictions (If Ever Re-evaluated):** Hyperdrive operates primarily as a transaction-mode pooler. Transaction pooling conflicts with transaction-local prepared statement caching and strict RLS `set_config(..., true)` assumptions unless `statement_cache_capacity` and driver modes are re-audited under a dedicated ADR. Do **not** deploy Hyperdrive without separate security sign-off.
4. **TLS Origin Strictness:** If Cloudflare proxies to `vs-api`, origin mode MUST be **Full (Strict)** with valid origin certificates.

## 4. Provisioning Status

No Cloudflare accounts, DNS zones, Workers, KV namespaces, D1 databases, or Hyperdrive configs were created or modified in W05.
