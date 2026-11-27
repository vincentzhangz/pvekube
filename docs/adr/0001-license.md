# 0001: MIT license only

Status: accepted, 2026-11-27

## Context

The project needs a single permissive license that is easy for operators and
companies to adopt. Dual MIT/Apache-2.0 is common in Rust, but it adds a second
license file and a choice for downstream users without a concrete benefit here.

## Decision

pvekube is licensed under the MIT license. `Cargo.toml` declares `license =
"MIT"` and the repository ships `LICENSE-MIT`.

Dependencies may carry other licenses. `deny.toml` keeps an allowlist of
permissive licenses for the dependency graph; it does not change the license of
pvekube itself.

## Consequences

- One license file and one identifier in every crate.
- Contributions are accepted under MIT (inbound = outbound).
- A dependency that is not on the allowlist fails `cargo deny check` instead of
  silently changing the project's licensing surface.
