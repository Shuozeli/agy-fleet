# Contributing

Thanks for your interest in agy-fleet.

## Ground Rules

- Be respectful and constructive.
- Never commit real API keys, OAuth tokens, `.env` files, `configs/employees.yaml`, `data/` runtime databases,
  generated assets, backups, or account emails. Use `configs/employees.example.yaml` and `.env.example` as
  templates and synthetic test identities.
- Keep changes focused and include tests for bug fixes/features.

## Development Setup

Prerequisites: recent stable Rust, `protoc`, `bash`, `curl`, and `git`. Docker is optional unless you test
the container deployment.

```bash
cargo fmt --all
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The test suite includes hermetic end-to-end tests that spawn a controller, mock workers and a fake `agy`
script in temporary directories; no real accounts or network access to generation providers are required.

## Layout

- `crates/fleet-proto`: protobuf definitions and tonic bindings (`proto/agyfleet/v1/fleet.proto`).
- `crates/fleet-core`: auth, config, parsers, SQLite store, vault, quota parser.
- `crates/fleet-controller`: gRPC hub, shared-pool scheduler/circuit breaker, HTTP API and dashboard.
- `crates/agy-proxy`: worker daemon, job runner, PTY/login manager, hook IPC.
- `crates/agy-audit-hook`: CLI hook binary run by the agent.
- `crates/fleetctl`: employee/reviewer CLI.
- `crates/fleet-e2e`: end-to-end tests; `crates/agy-audit-hook/tests/`: hook integration tests.
- `migrations/`: additive SQLite schema migrations (embedded in the controller/core build).
- `docs/image-generation-api.md`: client-facing image-generation API reference.
- `scripts/monitor-fleet.py`: optional local health/quota monitoring helper.

## Pull Requests

1. Describe the problem and approach.
2. Add or update tests; run formatting, clippy and the full workspace test suite.
3. Call out auth, schedule/capacity, vault, or migration changes explicitly in the PR description.
4. By contributing you agree your contributions are licensed under Apache-2.0.

For vulnerabilities, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
