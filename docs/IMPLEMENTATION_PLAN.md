# Implementation Plan — VerifyStack

Authoritative reference: [docs/VerifyStack_SDE_v2.0.md](VerifyStack_SDE_v2.0.md) (Sections 2, 14, 16, 17).

> **Execution policy:** No acceptance test (`T01`–`T48`) may be marked passed until its corresponding implementation exists and the test has been executed with observed passing results.

## 1. Critical Path & Sequencing

```text
W01 (Foundation & Fixture Oracle)
 ├──> W02 (Domain Core & Local CLI Engine)
 ├──> W03 (Safe Transport & Bounded Inspector)  [depends: W01, W02]
 ├──> W04 (Identity, Auth & Secret Scoping)     [depends: W01]
 └──> W05 (PostgreSQL Persistence & Queue)      [depends: W02]
       └──> W06 (Canonical Evidence & Release)  [depends: W02, W05]
             ├──> W07 (CLI Hosted, UI, OpenAPI) [depends: W02, W05, W06]
             └──> W08 (CI/CD & Supply Chain)    [depends: W06, W07]
                   └──> W09 (AWS IaC & Demo)    [depends: W03–W08]
                         └──> W11 (Pilot Signing & Egress Review) [depends: W09, W10]
W10 (Competitor Baseline, Usability & Cost) [starts after W01; repeats after W07]
```

## 2. Work Packages (`W01`–`W11`), Tasks, Failure Register (`F01`–`F98`), and Acceptance Gates (`T01`–`T48`)

| WP | Tasks | Scope & Dependencies | Failure IDs Addressed | Acceptance Tests | Current Status |
|---|---|---|---|---|---|
| **W01** | `W01.1`–`W01.3` | Repo foundation & Rust compatibility spike (`W01.1`), synthetic A/B fixture oracle in secure/vulnerable modes (`W01.2`), trusted identity/revision metadata + local context fault modes (`W01.3`) | Foundation for `F01`–`F98` | Baseline for `T01`, `T02`, `T05`–`T11` | `W01.1`–`W01.3` **Implemented & Validated** |
| **W02** | `W02.1`–`W02.4` | Strict domain types & `rule.schema.json` (`W02.1`), RFC 8785 canonical rule hash & 5-probe plan (`W02.2`), pure evaluator & property tests (`W02.3`), local CLI fixture flow (`W02.4`). Depends: `W01` | `F01`, `F02`, `F03`, `F04`, `F05`, `F06`, `F07`, `F08`, `F09`, `F10`, `F11`, `F12` | `T01`–`T11`, `T13` (**Validated** in pure evaluator; `T01`, `T02`, `T05`, `T06`, `T08`, `T09`, `T10` HTTP limits, `T13` **Validated** via local fixtures/release CLI incl. 30x repeats); `T12` (core parser, Draft 2020-12 parity & CLI `validate` **Validated**; HTTP `422` pending `W07`) | **Audited & Approved for W03 Advancement** (`docs/audits/W02_SECURITY_REVIEW.md`, `W02_TEST_REPORT.md`; `W02` local scope only) |
| **W03** | `W03.1`–`W03.4` | Target approval & URL/path allowlist (`W03.1`), bounded transport, verified `rustls` TLS & connection-coupled DNS/IP check (`W03.2`), header/body inspector & synthetic marker scan (`W03.3`), negative network/resource tests (`W03.4`). Depends: `W01`, `W02` | `F13`, `F14`, `F15`, `F16`, `F17`, `F18`, `F19`, `F20`, `F21`, `F22`, `F23`, `F24` | `T14`–`T18`, `T23`, transport `T31` (**Validated**) | **Completed (Conditional on `UD-07` / `W08` / `W09`)** (`docs/audits/w03/*`) |
| **W04** | `W04.1`–`W04.3` | Credential/context adapters (`W04.1`), Cognito JWT, project RBAC, CI & runner principal separation (`W04.2`), revocation checks, version snapshots & canary redaction (`W04.3`). Depends: `W01` | `F25`, `F26`, `F27`, `F28`, `F29`, `F30`, `F31`, `F32`, `F33`, `F34` | `T05`, `T06`, `T19`–`T23`, `T31`, `T46` (**Validated** against in-memory/mock/local fixtures; durable DB/IAM pending `W05`/`W09`) | **Completed (Conditional on `DL-020` `W05` DB Persistence, `W08` `libFuzzer`, `W09` Live AWS IAM)** (`docs/audits/w04/*`) |
| **W05** | `W05.1`–`W05.4` + `W05.EXT` | PostgreSQL schema (`0001`–`0011`), composite FKs, separated DB roles & acyclic `FORCE RLS` (`W05.1`), persistent auth, idempotency & global/target slots (`W05.2`), `SKIP LOCKED` claim + contention retry, heartbeat, fencing, sweeper & atomic `vs_core::evaluate` completion (`W05.3`), crash/DB outage, TLS `verify-full`, live Supabase pooler push, `pg_dump`/`pg_restore` & **W05.EXT `1M`-record synthetic generator, `10/50/100`-client RLS benchmarks & index optimization** (`W05.4` / `W05.EXT`). Depends: `W02` | `F35`–`F46` | `T24`–`T31`, `T45`, `T46` + W05.EXT `1M` integrity/RLS/perf suites (**Validated** on local PG `18.6`; live Supabase `17.12` quota `12 MB / 500 MB` verified; AWS RDS awaits `W09`) | **Completed (Conditional only on `W09` AWS RDS & `W08` Linux `libFuzzer`; see `docs/testing/W05_*.md` for `c=50/100` multi-tx latency notes)** |
| **W06** | `W06.1`–`W06.2` | RFC 8785 canonical JSON, golden vectors, export & hash check (`W06.1`), trusted deployment registry, 15-min freshness & coverage policy (`W06.2`). Depends: `W02`, `W05` | `F47`, `F48`, `F49`, `F50`, `F51`, `F52`, `F53`, `F54`, `F55`, `F56` | `T24`, `T31`, `T36`, `T37`, `T43` (`NOT_RUN`) | Pending |
| **W07** | `W07.1`–`W07.4` | Freeze `openapi.yaml` & implement endpoints (`W07.1`), React JS/JSX + Vite routes (`W07.2`), CLI hosted mode (`W07.3`), README & <=10-min onboarding drill (`W07.4`). Depends: `W02`, `W05`, `W06` | `F79`, `F80`, `F81`, `F82`, `F83`, `F84`, `F85`, `F86`, `F87`, `F88` | `T32`, `T33`, `T47` (`NOT_RUN`) | In progress. [W07.2 sample UI](../frontend/README.md) implemented. Hosted integration pending. |
| **W08** | `W08.1`–`W08.2` | `test.yml`, `build.yml` SBOM/scans/digest (`W08.1`), `deploy.yml`, `verify.yml`, `promote.yml` protected gate (`W08.2`). Depends: `W06`, `W07` | `F57`, `F58`, `F59`, `F60`, `F61`, `F62`, `F63`, `F64`, `F65`, `F66` | `T34`–`T38`, `T48` (`NOT_RUN`) | Pending |
| **W09** | `W09.1`–`W09.3` | AWS pricing & private TLS/DNS network spike (`W09.1`), OpenTofu VPC/RDS/ECS/Cognito/Amplify/Secrets (`W09.2`), cloud smoke, backup restore & teardown drill (`W09.3`). Depends: `W03`–`W08` | `F67`, `F68`, `F69`, `F70`, `F71`, `F72`, `F73`, `F74`, `F75`, `F76`, `F77`, `F78` | `T39`–`T42` (`NOT_RUN`) | Pending |
| **W10** | `W10.1`–`W10.2` | Competing baseline (Postman/StackHawk) & user interviews (`W10.1`), unit cost & repeat-usage validation (`W10.2`). Depends: `W01`, repeat after `W07` | `F89`, `F90`, `F91`, `F92`, `F93`, `F94`, `F95`, `F96`, `F97`, `F98` | `T47` (`NOT_RUN`) | Pending |
| **W11** | `W11.1`–`W11.2` | AWS KMS evidence signing & verification (`W11.1`), external target egress review & independent security review (`W11.2`). Depends: `W09`, `W10` | `F48`, `F54`, pilot egress & governance | `T44`, `T48` (`NOT_RUN`) | Pending |

## 3. Acceptance Test Matrix (`T01`–`T48`)

Current acceptance status across SDE Section 14.2 (`T01`–`T48`):

- **Engine & Evaluator (`W02`):** `T01`–`T11`, `T13` (**Validated** via pure evaluator unit/property tests in `vs-core`; `T01`, `T02`, `T05`, `T06`, `T13` also **Validated** end-to-end against local `demo-api` via `vs-transport`/`vs-cli` including 30x secure/vulnerable repeats), `T12` (core rule validation & CLI `validate` **Validated**; HTTP `422` API endpoint pending `W07`).
- **Transport & Target Policy (`W03`):** `T14`–`T18`, `T23`, transport `T31` (**Validated** via `vs-transport` & live `verifystack.exe`; `ControlledPilot` disabled fail-closed pending `UD-07` & `W09`).
- **Auth, Authz & Secrets (`W04`):** `T05`, `T06`, `T19`–`T23`, `T31`, `T46` (**Validated** via `vs-api` & `vs-runner` suites + live `vs-api.exe`/`verifystack.exe`; durable persistence in `W05`, live AWS Cognito/IAM/KMS in `W09`/`W11`).
- **Persistence & Queue (`W05`):** `T24` (historical mutation rejected + golden hash vector), `T25` (idempotency same run / changed body 409), `T26` (global & per-target concurrency cap enforced), `T27` (worker crash/lease expiry -> ERROR & slot reclaimed), `T28` (late worker completion 409), `T29` (DB failure during finalize -> no partial PASS), `T30` (cross-project FK mismatch rejected by DB), `T45` (queue deadline / target quota exceeded -> 429 or ERROR, no probe), `T31` (DB/error canary isolation), `T46` (mid-run revocation blocks PASS while keeping FAIL) (**Validated** against live Supabase PostgreSQL `17.12` pooler & local PostgreSQL `18.6`; AWS RDS awaits `W09`).
- **UI, CLI & CI Release Gate (`W06`–`W08`):** `T32` (new engineer onboarding <=10 min), `T33` (UI polling deadline/offline/permissions states), `T34` (secure deployment CI gate exit 0), `T35` (vulnerable/invalid CI gate nonzero), `T36` (reused old PASS blocked), `T37` (missing rule/unverified provenance blocked), `T38` (CI timeout/skip/modified rule blocked), `T43` (altered manifest rejected by hash check).
- **AWS, Ops & Validation (`W09`–`W11`):** `T39` (AWS private DB/runner network policy verified), `T40` (AWS secure/vulnerable smoke PASS/FAIL), `T41` (backup/restore & restart integrity), `T42` (budget/teardown drill), `T44` (pilot signature verification), `T47` (competing baseline & onboarding benchmark), `T48` (pending required release signature blocks promotion).

## W03 Completion & Gating Summary
- **Completed (`W03.1`–`W03.4`):** Modularized `crates/transport/src/` (`target.rs`, `destination.rs`, `resolver.rs`, `policy.rs`, `client.rs`, `deadline.rs`, `cancellation.rs`, `limits.rs`, `inspector.rs`, `observation.rs`, `error.rs`, adapter `local_fixture.rs`), verified via `T14`–`T18`, `T23`, `92/92` tests, `80,000` W03 Proptest cases, `15,500` deterministic fuzz cases, `cargo-mutants` (`0` unexplained security survivors), `cargo-llvm-cov` (`90.41%` `vs-transport`), and live `30/30` + `30/30` release CLI repeats (`docs/audits/w03/*`).
- **Fail-Closed Conditions Carried Forward:** `ExecutionProfile::ControlledPilot` stays disabled (`PolicyViolation::HostedProfileDisabled`) until `UD-07` resolves HTTP/1.1 pre-parse 16 KiB wire header enforcement and `W09`/`W11` validate cloud VPC egress isolation and IAM scoping.
