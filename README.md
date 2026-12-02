# Pylon SDK

The registry, wire protocol and registry records used to connect business software to
[Pylon for Mac](https://pylon.koinon.group/). Start with the
[registry template](https://github.com/synestheticsystems/pylon-registry-template).

This initial source release targets Pylon 0.1.1. It speaks `koinon/pylon/2`, retains the
released version-1 registration compatibility path, and includes the
`koinon/pylon/direct/1` protocol types. It does not include the native Pylon app.

## Crates

- `koinon-pylon-server`: `run_from_environment()` runs a registry on a current-thread
  Tokio runtime, backed by SQLite or Postgres. Discovery listens on `PYLON_HTTP_PORT`
  (8080); the authenticated API listens on `PYLON_API_BIND` (127.0.0.1:8081).
- `koinon-pylon-protocol`: discovery, signed jobs, registration and direct protocol types,
  plus the registry HTTP request and response types.
- `koinon-pylon-model`: the records needed by the registry and compatibility migration.
- `koinon-pylon-sender`: a [direct sender library](pylon/sender/README.md) with persistent
  pairing, signed print jobs, device listing and scale reads. Includes a runnable example.

These are Git dependencies, pinned together to a commit. They are not crates.io releases.
All external dependencies are public. The lockfile pins the tested dependency graph.
Rust 1.99.1 was used for validation.

```sh
cargo test --locked
cargo fmt --all --check
```

The tests include simulated stations, a local identity provider and synthetic frozen
version-1 exchanges. The SQLite fixture is generated test data (Ada, Acme and Globex),
not a production database. Tests generate signing keys at runtime or use explicitly
fixed test keys. Native window, LAN discovery and physical device validation are separate
from this suite.

## Registry settings and limits

See the template for initialization, OIDC configuration, deployment, HTTP examples and
validation. The registry requires persistent endpoint and session keys in production.
`PYLON_CATALOG_FILE` optionally names an operator-supplied JSON catalog. No private vendor
catalog is included. Without a catalog, no raw printer-language mappings are advertised.

The server API supports one hosted application per registry. It does not provide a UI or
an OIDC login client for your business software. `/ws` retains the delivered policy,
which allows authenticated users to read records across scopes; do not expose that route
in a multi-tenant deployment. The default public listener exposes only discovery and
health. REST authorization remains scope checked. Token replay memory is process local.
Connection admission has no global rate limit; use network controls appropriate to your
installation. These limitations are inherited from the delivered implementation.

The protocol and minted definitions match the delivered release. This extraction changes
HTTP listener separation and catalog loading; it does not implement a new envelope format.
