# Pylon SDK

Connect your application to printers and scales through
[Pylon](https://pylon.koinon.group/). Use the [direct sender library](pylon/sender/README.md)
to pair with Pylon and send jobs from your application. To give a cloud application a
REST API, start with the
[registry template](https://github.com/synestheticsystems/pylon-registry-template).

## Crates

- `koinon-pylon-server`: `run_from_environment()` runs a registry on a current-thread
  Tokio runtime, backed by SQLite or Postgres. Discovery listens on `PYLON_HTTP_PORT`
  (8080); the authenticated API listens on `PYLON_API_BIND` (127.0.0.1:8081).
- `koinon-pylon-protocol`: discovery, signed jobs, registration and direct protocol types,
  plus the registry HTTP request and response types.
- `koinon-pylon-model`: device, registration and access records used by the registry.
- `koinon-pylon-sender`: a [direct sender library](pylon/sender/README.md) with persistent
  pairing, signed print jobs, device listing and scale reads. Includes a runnable example.

Use these crates as Git dependencies and pin them to the same SDK commit.

The registry supports `koinon/pylon/2` and version-1 station registrations. Direct
connections use `koinon/pylon/direct/1`.

## Build the SDK

Use the lockfile for a reproducible build. On Linux, install `pkg-config` and the OpenSSL
development headers. The following commands select Rust 1.99.1:

```sh
rustup toolchain install 1.99.1 --profile minimal --component rustfmt
cargo +1.99.1 test --locked
cargo +1.99.1 fmt --all --check
```

## Registry settings and limits

Follow the [registry template's setup guide](https://github.com/synestheticsystems/pylon-registry-template)
for database initialization, sign-in configuration, deployment and HTTP examples. Keep
the endpoint and session keys persistent across restarts. Set `PYLON_CATALOG_FILE` to
your JSON catalog if you need to advertise raw printer-language mappings; without a
catalog, none are advertised.

Each registry serves one hosted application. Your application supplies its own UI and
OIDC login flow.

The public HTTP listener serves discovery and health. Keep `/ws` private in a
multi-tenant deployment: authenticated WebSocket clients can read records across
scopes. REST requests enforce scope permissions. Token replay detection is kept in memory, resets on restart and is not shared
between registry processes. Apply connection-rate controls at your network
boundary; the server has no global connection-rate limit.
