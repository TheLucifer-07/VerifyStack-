# Decision Log & Unresolved Questions — VerifyStack

Authoritative reference: [docs/VerifyStack_SDE_v2.0.md](file:///Users/animireddyhemachandu/Desktop/VerifyStack/docs/VerifyStack_SDE_v2.0.md) (especially Section 19.1 & 19.2).

## 1. Phase 0 Decisions (Recorded `W01.1`)

| ID | Decision | Rationale | SDE Ref |
|---|---|---|---|
| `DL-001` | Rust package names: `vs-core`, `vs-transport`, `vs-evidence`, `vs-api`, `vs-runner`, `vs-cli` (`[[bin]] name = "verifystack"`). | Matches `cargo run -p vs-api`, `cargo run -p vs-runner` (Section 11.1) and `verifystack` binary (Section 10.2). | Sec 4, 10.2, 11.1 |
| `DL-002` | Defer external Cargo dependencies, `rust-toolchain.toml`, and `Cargo.lock` until Rust is installed and the W01 compatibility spike passes. | `rustc`/`cargo`/`rustup` are not currently installed on the development machine; SDE Section 4 forbids inventing exact package versions before testing. | Sec 4, 19.2 |
| `DL-003` | Set `edition = "2021"`, `unsafe_code = "forbid"`, `clippy::unwrap_used = "deny"` in workspace `Cargo.toml`. | Enforces memory safety and prevents `.unwrap()` panics on untrusted inputs across all crates. | Sec 4 |
| `DL-004` | Enforce one-way Cargo dependency edges (`vs-api` omits `vs-transport`; `vs-runner` omits DB crates; `vs-core` has zero external I/O deps). | Mirrors trust boundaries at compile time. | Sec 3.2, 4 |
| `DL-005` | Defer `compose.yaml` and `LICENSE` creation. | `compose.yaml` services depend on `W01.2` (`demo-api`) and `W05` (`db`); `LICENSE` requires explicit founder approval. | Sec 11.1, 19.2 |
| `DL-006` | Use Rust/Axum (`axum 0.8.9`, `tokio 1.54.1`) for both VerifyStack and the independent `demo-api` synthetic fixture oracle, registered in workspace `Cargo.toml` without depending on `vs-core`, `vs-transport`, or `vs-evidence`. | SDE Section 11.3 permits Express.js or Rust; using Rust/Axum avoids Node.js backend proliferation, preserves a single backend toolchain/lockfile (`Cargo.lock`), enforces `unsafe_code = "forbid"`, and keeps `demo-api` decoupled from the verification engine. | Sec 4, 11.3 |
| `DL-007` | Pin Rust toolchain `1.100.1` in `rust-toolchain.toml` (with `clippy` and `rustfmt`) and commit `Cargo.lock` after W01 compatibility verification on `aarch64-apple-darwin`. | Resolves `UD-01` and establishes reproducible `--locked` workspace builds. | Sec 4, 19.2 |
| `DL-008` | Keep `vs-core` free of canonicalization/hashing crates (`sha2`, `serde_json_canonicalizer`) and place RFC 8785 JCS + SHA-256 in `vs-evidence` (`crates/evidence`). | Preserves one-way workspace layering (`vs-evidence` -> `vs-core`, `vs-cli` -> `vs-core` + `vs-evidence` + `vs-transport`) without circular dependencies. | Sec 4, W02.2 |
| `DL-009` | Implement a pure-Rust RFC 8259 JSON pre-validator (`validate_strict_json_bytes`) in `vs-core` ahead of `serde_json::from_slice`. | `serde_json` overwrites duplicate JSON object keys by default; the pre-validator rejects duplicate decoded keys (including `\uXXXX` escapes), nesting > 32, and payloads > 16 KiB before deserialization. | Sec 5.1, 6.2, T12 |
| `DL-010` | Add `serde_json_canonicalizer 0.4.1`, `sha2 0.11.3`, `hex 0.4.3`, `proptest 1.12.0`, `reqwest 0.13.5` (`rustls`, `http2`, no `default-features`), `url 2.5.9`, and `clap 4.6.10` (`derive`) to workspace dependencies. | Satisfies locked W02 stack requirements (`RFC 8785`, `SHA-256`, property tests, `rustls`, CLI); `reqwest` omits `system-proxy`, `cookies`, and auto-decompression. | Sec 4, W02 |
| `DL-011` | Add startup-only `DEMO_API_CONTEXT_FAULT` (`none`, `inactive_challenger`, `same_tenant`) restricted to `APP_ENV=local` in `demo-api`. | Enables genuine local HTTP verification of `T05`/`T06` invalid-context scenarios without inventing a runtime mode-toggle endpoint. | Sec 11.3, W01.3 |
| `DL-012` | Keep `reqwest::redirect::Policy::none()`, classify disallowed redirects (external/credentialed/duplicate/missing `Location` on `301/302/303/307/308`) as `RedirectBlocked` (`ERROR / POLICY_BLOCKED`), and classify ordinary non-followed same-origin `3xx`/`304` as `INCONCLUSIVE / UNEXPECTED_RESPONSE`. | Aligns Priority 1 (`T17`) and Priority 4 (`ordinary 3xx`) in SDE Section 5.4 while guaranteeing zero redirects are followed. | Sec 5.4, T17 |
| `DL-013` | Enforce interoperable integer bounds `[-(2^53 - 1), 2^53 - 1]` and nesting depth `<= 32` in `vs-evidence::canonical` (`EvidenceError::IntegerOutOfInteroperableRange`, `NestingTooDeep`). | Prevents silent precision collapse (`as f64`) in `serde_json_canonicalizer 0.4.1` for large `i64`/`u64` values outside IEEE 754 exact integer range. | Sec 9.1, T24 |
| `DL-014` | Add `.gitattributes` forcing LF (`eol=lf`) for source/contract/doc files, and accept `Timeout | NetworkError` (`ERROR`, CLI exit `12`) for unbound loopback fixture ports on Windows (`local_integration.rs`). | Resolves Windows `core.autocrlf=true` vs `rustfmt.toml` mismatches and Windows TCP SYN retry latency exceeding `2 s` `DEFAULT_CONNECT_TIMEOUT`. | Sec 6.2, 14, T13 |
| `DL-015` | Execute bounded deterministic pure-Rust fuzz harnesses on pinned `rustc 1.100.1` instead of installing nightly/`libFuzzer` on Windows MSVC; defer coverage-guided `libFuzzer` CI execution to Linux (`W08`). | `cargo-fuzz`/`libfuzzer-sys` lacks native support on `x86_64-pc-windows-msvc` without clang/WSL, and pinned `1.100.1` keeps workspace toolchain unchanged. | Sec 4, 14.1, W08 |

## 2. Specification Clarifications & Potential Contradictions Identified

| ID | Area | Observation in SDE v2.0 | Resolution / Action Needed |
|---|---|---|---|
| `SC-001` | Rule `cross_path` vs. `T12` | Section 5.1 states the cross path is derived from `owner_path` and cannot be independently specified (and the normative JSON example omits `cross_path`), whereas `T12` says `"Rule unknown/duplicate fields or wrong cross path -> 422; no job"`. | In `W02.1`, strictly reject any `cross_path` field as an unknown field (`422`) and derive cross path exclusively from `owner_path` server-side. Confirm in `contracts/rule.schema.json`. |
| `SC-002` | HTTP header limit & DNS pinning in Reqwest | Section 6.1/6.2 require max response headers 16 KiB and connection-coupled DNS/IP verification (`F15`, `T16`). Standard high-level `reqwest` APIs do not directly expose raw pre-parse header byte caps without custom `hyper`/connector instrumentation. | Dedicated `W03` transport spike required before selecting exact HTTP client crates; fail closed if requirements cannot be enforced. |
| `SC-003` | Local HTTP fixture vs. HTTPS-only policy | Section 11.1 uses `http://127.0.0.1:8081` locally, while Section 6.1 requires canonical HTTPS origins in hosted environments. | Enforce compile/runtime profile guard: loopback HTTP allowed ONLY when `APP_ENV=local` and `TARGET_APPROVAL_MODE=fixed_fixture`; hosted startup fails closed if local bypass or non-HTTPS origins exist (`T23`). |
| `SC-004` | Canonical JSON storage vs. JSONB | Section 9.1 permits storing canonical RFC 8785 bytes or reconstructing equivalently from `JSONB` with golden vectors. PostgreSQL `JSONB` normalizes key order/whitespace differently from RFC 8785 in edge cases. | Recommend storing canonical UTF-8 bytes alongside queryable metadata in `W05`/`W06` so `SHA-256` verification is exact (`T24`, `T43`). |
| `SC-005` | `vs-cli --local` vs. hosted trust | Section 3.2 states local CLI executes probes directly without API/DB, while Section 9.2 requires trusted deployment records for release gates. | Local CLI evidence MUST carry explicit local/untrusted provenance and MUST NOT satisfy hosted promotion gates. |

## 3. Unresolved Decisions & Blockers (Do Not Invent)

| ID | Unresolved Item | Owner | Blocking Gate | Source |
|---|---|---|---|---|
| `UD-01` | **Resolved (`DL-007`):** Install Rust toolchain (`rustup`, `rustc`, `cargo`) on development machine and execute W01 compatibility spike (`rust-toolchain.toml` pinned to `1.100.1` + `Cargo.lock`). | Developer / Machine Owner | Resolved for `W01`/`W02` | Machine inspection |
| `UD-02` | Start Docker daemon for local container workflows; install OpenTofu (`tofu`) prior to `W09`. | Developer / Ops | `W01.2` Compose / `W09` IaC | Machine inspection |
| `UD-03` | Software license selection for CLI/core and commercial terms. | Founders | Public repo / release | SDE 19.2 |
| `UD-04` | Exact hackathon deadline, AWS credits, allowed AWS services, target AWS region, and monthly spend ceiling. | Founders | Before `W09` provisioning | SDE 19.2 |
| `UD-05` | Private fixture TLS/DNS mechanism on ECS vs. controlled public HTTPS fallback. | Backend | `W09` network spike | SDE 6.1, 19.2 |
| `UD-06` | Trusted deployment record implementation and fixture context oracle protocol. | Both | `W01.3` / `W06.2` | SDE 19.2 |
| `UD-07` | Exact HTTP stack capability for 16 KiB header limit and DNS-to-connect IP pinning. | Backend | `W03` transport spike | SDE 19.2 |
| `UD-08` | Security vulnerability reporting contact email/channel, independent pilot reviewer, and pilot data-processing/target-authorization docs. | Founders / Security Reviewer | Public repo / `W11` | SDE 15, 19.2 |
