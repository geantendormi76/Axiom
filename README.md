# Axiom

> **Status: PAUSED (2026-10-22).** Resume from `HANDOFF.md` §12 and §17. No confirmed finding or bounty submission is pending.

Authorization-scoped web security audit pipeline: recon → evidence → detection →
double-blind replay → promotion → report projection. Every request has exactly one
physical egress path and passes a fail-closed authorization gate first.

**Start here: [`HANDOFF.md`](HANDOFF.md)** (current progress/handoff) · [`docs/STATUS.md`](docs/STATUS.md) (navigation) — the single navigation entry
(pipeline, commands, invariants, blockers, cleanup record).

## Quick start

```bash
cd /home/zhz/Axiom

# architecture compliance (must stay 100% PASS)
uv run --project python python tools/audit/g01_static_audit.py

# test suite
uv run --project python python -m pytest python/tests -q

# full multi-host campaign: probe → crawl → JS → tasks → detect → summary
uv run --project python python python/scripts/campaign.py \
  --hosts hosts.txt --out-root artifacts/campaign-<date> \
  --authorization-record configs/local/authorized_canary.json \
  --max-tasks-per-host 40 --max-probes 300 --rate-limit 1.5 --max-concurrency 2

# single-host audit (what campaign calls internally)
uv run --project python python python/scripts/run_targeted_audit.py \
  --tasks <tasks.json> --base-url https://<host> --target-domain <host> \
  --authorization-record configs/local/authorized_canary.json \
  --detectors --skip-mutation --max-probes 300 \
  --rate-limit 1.0 --max-concurrency 4 --output-dir artifacts/<host>
```

## Repository map (main line only)

| Path | Responsibility |
|---|---|
| `python/packages/core/src/axiom/` | audit core (scope, transport, recon, oracle, verifier, gates, reporting) |
| `python/scripts/` | CLI entry points (campaign / probe / discover / crawl / JS download / audit) |
| `python/tests/` | contract + end-to-end tests (local fixtures, no public egress) |
| `configs/local/` | real authorization record (gitignored) |
| `docs/adr/` | decisions 0005–0016 (source of truth) |
| `docs/STATUS.md` | current state, invariants, blockers |
| `docs/research/2026-10-REFACTOR-ROADMAP.md` | **binding Phase 0–4 roadmap**: truth-chain fixes, surface model, verification, delivery |
| `docs/research/PHASE0-D1-D12-PATCH-PLAN.md` | Phase 0 patch/test plan (truth chain + minimal AST fix) |
| `docs/research/P0-BENCHMARK-2026-10.md` | Juice Shop benchmark: discovery recall, SQLi FN, negative control |
| `docs/ai/GPT-PROJECT-BRIEF.md` | external review brief and hard constraints |
| `docs/ai/TEST-INVENTORY.md` | test coverage map |
| `third_party/` | pinned external data assets (wordlists/templates/labs) + notices |
| `tools/repomix/` | packs for external GPT review (`1_.json` core 115k tokens, `2_.json` full 170k) |
| `tools/audit/` | architecture compliance auditor |
| `crates/`, `node/` | reserved language boundaries (not on the audit path) |
| `data/`, `models/`, `artifacts/` | local/generated/optional data (gitignored) |

## Non-negotiable invariants

1. Single physical egress: `HttpTransport → CurlToolAdapter` only.
2. Exact-match host authorization; wildcard subdomains are rejected.
3. `READ_ONLY_CANARY` = GET/HEAD; write-method detectors are skipped explicitly.
4. No marker, no confirmation: unmarked or latency-unproven hits stay `NEEDS_VALIDATION`.
5. Current implementation: `PromotionGate` writes `CONFIRMED`; Phase 0 will separate confirmation from promotion (see roadmap §6).
