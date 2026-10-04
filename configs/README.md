# Configuration Injection Contract

`configs/` is the declarative configuration boundary of the repository.
Product code must not scatter environment-specific constants across source files.

## Intended precedence

```text
base -> profile -> local -> environment -> CLI
```

Later layers override earlier layers.

This scaffold defines the configuration contract and storage boundary only.
It does **not** claim to provide a runtime resolver. A resolver must be owned by a
concrete runtime package and must expose one validated, typed configuration object
before domain logic begins.

## Layers

- `base/`: repository-wide defaults and stable paths.
- `profiles/`: named execution profiles such as research.
- `local/`: developer-machine overrides; never commit secrets.
- environment variables: runtime-specific overrides.
- CLI arguments: explicit invocation-time overrides.
