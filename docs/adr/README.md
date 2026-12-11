# Architecture Decision Records (ADRs)

VerifyStack tracks binding architectural decisions in this directory. All ADRs trace back to [docs/VerifyStack_SDE_v2.0.md](file:///Users/animireddyhemachandu/Desktop/VerifyStack/docs/VerifyStack_SDE_v2.0.md) Section 19.1 and [docs/DECISION_LOG.md](file:///Users/animireddyhemachandu/Desktop/VerifyStack/docs/DECISION_LOG.md).

## Baseline ADRs (From SDE v2.0 Section 19.1)

| ADR | Decision | Key Consequence / Trade-off |
|---|---|---|
| ADR-01 | Rust reusable core (`crates/core`, `crates/transport`, `crates/evidence`) | Strong typed contracts; no language rewrite without evidence |
| ADR-02 | PostgreSQL for queue, slots, leases, and evidence | Atomic state & relational integrity; defer SQS/Redis/vector DB |
| ADR-03 | Five-probe PASS path (P1/P2 -> P3 -> P4/P5 + pre/post context) | Stronger context validation; higher latency (~5 probes); not formal proof |
| ADR-04 | Separate hosted runner (`apps/runner`) | Narrower privilege/egress boundary; internal auth & lease complexity |
| ADR-05 | Fixed synthetic AWS demo target (`demo-api/`) | Safe bounded demo; limits arbitrary target onboarding |
| ADR-06 | Deterministic evaluator, no AI in verdict path | Reproducible verdicts; manual rule authoring initially |
| ADR-07 | RFC 8785 canonical JSON + SHA-256 first, KMS signing in pilot | Avoids false tamper-proof claims; defers KMS operational complexity to W11 |
| ADR-08 | Immutable artifact digest release binding | Requires trusted deployment controller; rejects git SHA alone |
| ADR-09 | React JavaScript/JSX SPA with Vite | Low complexity; no TypeScript or SSR requirement |
| ADR-10 | Single-organization pilot | Reduces multi-tenant blast radius; multi-org SaaS requires separate review |

## Creating a New ADR

Before introducing a new dependency, altering crate boundaries, or resolving an open architectural question in `docs/DECISION_LOG.md`, create `docs/adr/ADR-XXXX-short-title.md` containing:
1. Context & SDE reference (`Section`, `FR`/`NFR`, `FXX`, `TXX`)
2. Decision
3. Rejected alternatives
4. Security & operational consequences
5. Approval record
