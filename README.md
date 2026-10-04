# Axiom

An AI engineering monorepo for research, inference, agents, training, data processing,
systems software and future product surfaces.

## Repository map

| Path | Responsibility | Lifecycle |
|---|---|---|
| `crates/` | Rust workspace packages (systems / native capabilities) | source |
| `python/` | uv-managed Python workspace (ML / data / evaluation) | source |
| `node/` | pnpm-managed Node.js / TypeScript workspace (Agent Harness / extensions / tooling) | source |
| `configs/` | declarative configuration contracts and registries | declarative |
| `data/` | target-scoped runtime/research data | local / generated |
| `models/` | model metadata, weights, adapters and caches | external / large |
| `artifacts/` | generated reports and pipeline outputs | generated |
| `docs/` | architecture, research and AI handoff knowledge | durable |
| `tools/` | developer tooling | tooling |
| `tmp/` | disposable workspace | ephemeral |

## Language boundaries

Use the directory boundary as a default implementation rule:

- Rust -> `crates/`
- Python -> `python/`
- Node.js / TypeScript -> `node/`

Do not create language-specific source directories at the repository root.
Do not place shared implementation in a container directory such as `crates/src`.

## Desktop / Tauri

No desktop application is scaffolded at this stage. Do not advertise desktop commands
until an explicit `apps/` boundary and a real Tauri application have been introduced.

## Core commands

Rust workspace:

```text
cargo check --workspace
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features
```

Python workspace:

```text
cd python
uv sync
uv run pytest
uv run ruff check .
uv run mypy packages
```

Node / TypeScript workspace:

```text
pnpm install
pnpm node:typecheck
pnpm node:test
pnpm node:build
```

AI context packaging:

```text
npx repomix -c tools/repomix/1_.json
```

The context bundle is disposable and belongs under `tmp/repomix/`.

## Scaffold contract

This repository was designed by `ai_monorepo_scaffold.py` v2.0.0.
The generator's structural validator is the authority for scaffold-level topology checks.
