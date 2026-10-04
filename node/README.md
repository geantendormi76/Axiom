# Node / TypeScript Workspace

`node/` is the repository's exclusive Node.js / TypeScript boundary.

## Put here

- `packages/`: reusable Agent Harnesses, extensions, integrations and domain modules.
- `scripts/`: durable Node development utilities. One-off experiments belong in `tmp/`.
- `tests/`: workspace-level integration tests; package-local tests stay beside their package.

## Do not put here

- Rust systems capabilities: `crates/`.
- Python ML, data, experiments and evaluation: `python/`.
- Tauri / desktop applications: introduce an explicit `apps/` boundary only when that product surface actually exists.
