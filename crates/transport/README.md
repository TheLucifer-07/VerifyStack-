# `vs-transport` (`crates/transport`)

**Status:** Restricted local fixture transport Implemented & Validated (`W02.4`); full production egress enforcement deferred to `W03`.

- **Module:** `local_fixture.rs` (`LocalTransportConfig`, `LocalFixtureCredentials`, `LocalFixtureRunner`).
- **Controls enforced in `W02.4`:** Loopback-only origin allowlist (`127.0.0.1` / `::1` / `localhost`), `APP_ENV=local` guard, `GET` only, redirects disabled, proxy inheritance disabled (`no_proxy`), `Accept-Encoding: identity`, `application/json` validation, bounded `64 KiB` streaming body & `16 KiB` header sum checks, monotonic run deadline (`45 s`) and per-probe timeout (`5 s`), redacted `LocalSecret` `Debug`.
- **Explicit limitation:** Not safe for arbitrary external or hosted targets; DNS-to-connect IP pinning and wire-level header caps require `W03` (`T14`–`T18`).
