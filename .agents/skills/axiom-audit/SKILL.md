---
name: axiom-audit
description: >-
  Axiom 安全研究管线的可发现操作说明。Use when the operator asks to run,
  drive, or reason about the Axiom bug-bounty research CLI
  (python/scripts/run_targeted_audit.py), or when a candidate finding must be
  triaged through Axiom's RoE gate, evidence chain, verification, promotion,
  and bounty-eligibility pipeline. This skill only wires Pi to the existing CLI;
  it does not implement MCP, a Pi extension, or a second scanner. It never makes
  network requests by itself — every egress goes through the CLI's single
  physical curl exit and its Fail-Closed authorization gate.
allowed-tools: [bash]
metadata:
  surface: api
  attack_class: orchestration
---

# SKILL: Axiom Audit (CLI Orchestration & Safe Invocation)

> **AI LOAD INSTRUCTION**: Use this skill to operate the Axiom research pipeline
> through its existing CLI. You are an operator, not the scanner. You propose one
> minimal, authorized task at a time; the CLI enforces scope, read-only limits,
> and fail-closed authorization. Never fabricate authorization, never broaden
> scope, and never bypass the RoE gate.

---

## 0. What This Skill Is (and Is Not)

- **Is**: a discoverable instruction set that tells Pi how to safely drive the
  existing Axiom CLI (`python/scripts/run_targeted_audit.py`) and how to report
  its outcomes back to Pi.
- **Is NOT**: an MCP server, a Pi extension, a tool registry, or a scanner.
  Network egress is 100% owned by the CLI (single physical `curl` exit via
  `axiom/tools/curl_adapter.py`), not by this skill.
- **allowed-tools = `[bash]` only**: this skill does **not** emit `curl` or
  `ffuf` directly. It shells out to the CLI. Do not copy the `curl/ffuf`
  declaration from other skills — the CLI owns all HTTP and scanning.

---

## 1. Three Execution Tiers (distinguish before acting)

| Tier | Description | Authorization needed | Network |
|---|---|---|---|
| **A. Offline analysis** | Read docs, audit logs, static review of public/downloaded artifacts, run the CLI against a local `LocalFixtureServer`. | None (deterministic, no public target) | No public internet |
| **B. Controlled CLI execution** | Run `run_targeted_audit.py` against a **local** base URL (e.g. `127.0.0.1` fixture) for pipeline smoke checks. | None beyond local loopback | Loopback only |
| **C. Public active testing** | Run the CLI against a real external target (e.g. `ikuai8.com`). | **Explicit, current, verifiable human authorization required** (see §4) | Public internet |

Default to the lowest tier that answers the question. Tier C is **blocked**
until §4 is satisfied and the operator gives an explicit GO.

---

## 2. Authorization & Scope — Check First, Never Fabricate

Before any Tier C request:

1. **Confirm the authorization record exists and is current.**
   - Real record path: `configs/local/authorized_canary.json` (git-ignored; not committed).
   - The only repo-bundled record is `configs/examples/authorized_canary.example.json`.
     It is a **template** and is explicitly annotated "非真实授权证明"; its
     `valid_until` is `2026-01-02` (**expired**). **Do not treat it as real
     authorization.**
   - `load_authorization_record()` returns `None` when the real record is
     missing → the RoE gate **fails closed** for external targets. Missing
     authorization = no external request.
2. **Do not create, infer, or broaden authorization.** Never fill in
   `authorized_by`, time windows, subdomains, or approval流水 yourself. Never
   promote an example/expired record to a real one.
3. **Root domain ≠ all subdomains.** `ikuai8.com` authorization does **not**
   authorize `api.ikuai8.com`, `cloud.ikuai8.com`, related IPs, CDN, third-party
   identity/analytics/storage, or any host reached by redirect. Host matching is
   **exact-match** (`ADR 0011`); subdomains must be explicitly listed in both the
   authorization record and the runtime `ResearchScope.included_subdomains`.
4. **READ_ONLY_CANARY hard cap = `GET`/`HEAD` only** (`ADR 0009`). `POST/PUT/PATCH/DELETE`
   are rejected even if written into `allowed_methods`. `allow_destructive=true`
   cannot be self-granted via JSON — it is rejected before a scope is built.
5. **Do not let "research vendor X" imply the whole attack surface is in scope.**
   Target, subdomains, methods, rate limits, exclusions, and stop conditions must
   each be explicitly confirmed by the operator (and, for public programs, mapped
   to the authenticated project rules, e.g. 补天 `cid=65526`).

---

## 3. Calling the Existing CLI (parameters verified from source)

Source: `python/scripts/run_targeted_audit.py` (`parse_args`, lines ~68–78).

| Flag | Required | Default | Meaning (source-verified) |
|---|---|---|---|
| `--tasks` | **Yes** | — | Path to a tasks JSON/JSONL file (array of task objects, or `{"tasks":[...]}`) |
| `--base-url` | **Yes** | — | Target base URL, e.g. `http://127.0.0.1:8080` |
| `--output-dir` | No | `artifacts/audit_runs/run_latest` | Where the 8 deliverables are projected |
| `--target-domain` | No | auto from `--base-url` host | Legally authorized test domain |
| `--max-tasks` | No | `1` | Max tasks this run |
| `--timeout` | No | `5` | Per-request timeout (seconds) |
| `--authorization-record` | No | `None` → Fail-Closed | Path to the authorization JSON; missing = external targets blocked |

**Run as a subprocess** (recommended; keeps argv clean):

```bash
uv run --project python python python/scripts/run_targeted_audit.py \
  --tasks <tasks_file> \
  --base-url <base_url> \
  --output-dir <out_dir> \
  [--target-domain <domain>] \
  [--max-tasks <n>] \
  [--timeout <seconds>] \
  [--authorization-record configs/local/authorized_canary.json]
```

**Tasks file shape** (array of objects; verified from
`python/tests/test_targeted_audit_contract.py`):

```json
[
  {
    "task_id": "CANARY-TASK-001",
    "coverage_id": "cov-canary-auth",
    "attack_class": "authorization",
    "method": "GET",
    "path": "/ok",
    "endpoint_id": "GET:/ok",
    "tags": ["sensitive-route"],
    "source_file": "server.py",
    "line": 12
  }
]
```

---

## 4. Human GO / NO-GO (required before Tier C)

Do **not** run Tier C until the operator explicitly approves, each item confirmed
(not inferred):

- [ ] Target host and **explicitly listed** authorized subdomains (exact match)
- [ ] Allowed methods (default `GET`/`HEAD` under `READ_ONLY_CANARY`)
- [ ] Authorization time window (`authorized_at` / `valid_until`, future)
- [ ] Excluded paths / out-of-scope assets (third-party, CDN, prod vs test)
- [ ] Request rate / concurrency / stop conditions (must come from the program
      rules or explicit human approval — do **not** assume the internal `1 req/s`)
- [ ] The real authorization record is present and current
- [ ] This single task uses only allowed, non-destructive operations

Any unknown/missing/contradictory item → **NO-GO**, send no request.

---

## 5. Known Gaps — Do Not Auto-Fix From This Skill

The current CLI entry has **not** been proven to enforce, end-to-end:

- complete **request rate limiting** / concurrency caps,
- explicit **stop conditions** (error-rate, latency, WAF/block, out-of-scope
  response, real-data exposure),
- **cross-host redirect** hard interception (stopping the chain when a redirect
  leaves the authorized host).

These are documented gaps (see prior readiness audit). **Do not fix them from
this skill without a separate, approved atomic task.** Report them to the
operator if a task might trip them.

---

## 6. How to Report Back to Pi

After each CLI run, report the exit behavior honestly; never convert a
hypothesis into a confirmed finding:

- **Success (exit 0):** report Run ID, task count, confirmed-finding count, and
  the paths of the projected deliverables (e.g. `BOUNTY-SUBMISSION.md`,
  `findings.json`, `coverage-summary.md`). Note that CONFIRMED still must pass
  independent re-verification and human review before submission.
- **Authorization failure (Fail-Closed):** if an external target has no valid
  record, the CLI raises `AuthorizationPrerequisiteError` before any request.
  Report: "external target blocked — no valid authorization record; not sent."
- **Scope failure:** if a host/path/method violates the RoE gate
  (`OutOfScopeError` / `RoEBoundaryViolationError` / `DestructiveActionBlockedError`),
  report the exact violation and that the request was not sent.
- **Program exception / non-zero exit:** report stderr, the failing flag, and
  the tasks/base-url used. Do not retry against the same external target until
  the cause is understood.

---

## 7. Local Fixture Example (source-verified, Tier B)

The fixture is a **Python test helper**, not a standalone binary. Its startup is
verified from `python/tests/fixtures/local_server_fixture.py`:

- `LocalFixtureServer(host="127.0.0.1")` is a context manager; binds to a
  **random free port** (`port=0`) and exposes `.base_url` → `http://127.0.0.1:<port>`.
- Available routes include `/ok` (200), `/forbidden` (403), `/not_found` (404),
  `/echo_headers`, `/echo_body`, `/slow`, `/binary`, `/corrupt`.

**Bootstrap + CLI** (loopback only, no public network):

```bash
# 1) start the fixture and print its base_url, then run the CLI against it
uv run --project python python - <<'PY'
import json, subprocess, sys, tempfile, time
from pathlib import Path
sys.path.insert(0, "python/tests/fixtures")
from local_server_fixture import LocalFixtureServer

with LocalFixtureServer() as fx:
    tasks = [{"task_id":"CANARY-TASK-001","coverage_id":"cov-canary-auth",
              "attack_class":"authorization","method":"GET","path":"/ok",
              "endpoint_id":"GET:/ok","tags":["smoke"],"source_file":"server.py","line":12}]
    tf = Path(tempfile.mkdtemp()) / "tasks.json"
    tf.write_text(json.dumps(tasks), encoding="utf-8")
    out = Path(tempfile.mkdtemp())
    subprocess.run(["uv","run","--project","python","python","python/scripts/run_targeted_audit.py",
                    "--tasks",str(tf),"--base-url",fx.base_url,
                    "--output-dir",str(out),"--max-tasks","1","--timeout","2"], check=True)
    print("FIXTURE_BASE_URL", fx.base_url)
PY
```

This example is **verified against source** (fixture class/`base_url`, CLI flags,
and task shape all confirmed in `test_targeted_audit_contract.py`). It exercises
the full pipeline offline on loopback and requires **no authorization record**.

> **Note:** If you need a different route or a real external target, change
> `--base-url` and the task `path`. For external targets you must also pass a
> valid `--authorization-record` and satisfy §4; otherwise the CLI fails closed.

---

## 8. Safety Invariants (do not break)

- All egress goes through the CLI's single physical `curl` exit with `-K`
  credential isolation; this skill never opens sockets or runs `curl`/`ffuf` itself.
- Fail-Closed by default: no valid authorization → no external request.
- Read-only: `GET`/`HEAD` only under `READ_ONLY_CANARY`; no destructive verbs.
- Exact host scope: root domain does not imply subdomains/IPs/third-parties.
- Hypothesis ≠ fact: never promote a candidate to CONFIRMED/ELIGIBLE without the
  CLI's independent verification + promotion gate + human review.
