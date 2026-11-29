# 0002: One rustls crypto provider (`ring`)

Status: accepted, 2026-11-27

## Context

`reqwest` 0.13's `rustls` feature enables `aws-lc-rs`. `kube` defaults to
`ring`. Enabling both puts two crypto backends in the binary, increases the
static musl size, and makes cross-compilation harder.

## Decision

- `reqwest` uses `default-features = false` with `rustls-no-provider`.
- `kube` uses `default-features = false` with `client`, `rustls-tls`, `ring`,
  and `webpki-roots`.
- `russh` uses `default-features = false` with `flate2`, `ring`, and `rsa`
  (its default `aws-lc-rs` feature is off).
- The process installs `rustls::crypto::ring::default_provider()` once at
  startup, in `pvekube-proxmox::ensure_crypto_provider()` and
  `pvekube-k3s::ensure_crypto_provider()`.

Both crates resolve the same `rustls` 0.23, so one provider covers both TLS
stacks.

## Consequences

- `cargo tree -i aws-lc-rs` must fail; CI checks this explicitly.
- A single `ring` build is compiled for host and musl targets.
- If a future dependency requires `aws-lc-rs`, it needs a new ADR and a measured
  size/build impact before it lands.
