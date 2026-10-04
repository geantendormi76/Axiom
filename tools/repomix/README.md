# Repomix context contract

`1_.json` defines the repository's intended AI context packaging policy.

Important boundary:

- Source files are eligible for structural compression.
- Contract/configuration files remain uncompressed.
- `data/`, `models/`, `artifacts/` and `tmp/` are excluded.
- The header describes the intended compression mode; it does not guarantee that every
  parser succeeds for every file type. Always treat the generated bundle as a derived view.

## Reproducibility

The scaffold does not hard-code a Repomix version because the supported version belongs to
the repository's toolchain policy. Once reproducible context bundles become a release/evidence
requirement, pin the exact Repomix version through the project's package-management policy.
