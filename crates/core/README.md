# `vs-core` (`crates/core`)

**Status:** Implemented & Validated (`W02.1`–`W02.3`).

Pure, deterministic verification domain core for VerifyStack (`FR-03`, `FR-04`, `FR-05`, `F01`–`F12`, `T01`–`T13`).

- **Zero I/O dependencies:** Depends only on `serde`, `serde_json`, and `thiserror` (`proptest` in `dev-dependencies`). Contains zero Axum, SQLx, Reqwest, AWS SDK, or UI dependencies.
- **Modules:** `domain`, `validation`, `rule`, `context`, `plan`, `observation`, `outcome`, `reason`, `evaluator`, `error`.
- **Invariants:** Rejects unknown fields, duplicate JSON object members (including `\uXXXX` escapes), oversized rules (`>16 KiB`), nesting `>32`, equal actors/paths, non-canonical paths, and unsupported versions/kinds/denial statuses; derives `cross_path` solely from `owner_path`; enforces SDE Section 5.4 verdict precedence with zero missing-observation defaults.
