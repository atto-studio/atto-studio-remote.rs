# atto-studio-remote.rs

Remote development daemon for [Atto Studio](https://github.com/atto-studio), a native Rust IDE and model-independent AI coding harness.

## Status

> Status: local hardened scaffold of the remote development daemon model, with pinned host identity, CAS file sync and bounded PTY lifecycle. Nothing is published; Linux CI passed on GitHub Actions; Windows and other non-host platforms are NOT_EXECUTED.

## Implementation status

- Host fingerprint pinning with constant-time comparison; mismatches fail closed and never silently reconnect to another host.
- Workspace tokens stored only as SHA-256 digests; per-operation authorization against workspace and session ticket.
- Reconnect advances session epoch and fences stale tickets, transfers and PTYs.
- Canonical workspace confinement rejects absolute paths, traversal and symlink escapes.
- CAS file writes and chunked transfers verify revision and SHA-256 digests; failed/interrupted transfers leave existing files untouched.
- Argv-only PTYs with bounded counts/sizes, killed and reaped on close, reconnect, disconnect and drop.

## Build and test

Use a current stable Rust toolchain (verified with rustc/cargo 1.98.0):

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
```

## Verification record

- Date: 2026-12-20
- Platform: macOS 26.6.2 arm64 (Apple Silicon)
- Toolchain: rustc 1.98.0 (88d9e12ae 2026-08-18), cargo 1.98.0 (797e8a9bc 2026-08-05)
- Implementation revision: `b2cecfa5d413af28fc14c84899ecd7674a8ebe48` (this README status update is the following documentation-only commit)
- Source audit: no `LICENSE` file added (licensing pending); `#![forbid(unsafe_code)]`; crate lints deny `clippy::all` and `missing_docs`; shell-interpolation greps clean; `src` has no `unwrap`/`expect` (test code uses `expect` only in tests).
- Evidence labels: `VERIFIED` = command executed locally with the stated outcome; `FAILED` = executed and failed (none at final verification); `NOT_EXECUTED` = not run or not available.

| Check | Outcome |
| --- | --- |
| Formatting: `cargo fmt --all -- --check` | VERIFIED (pass) |
| Lints: `cargo clippy --all-targets --all-features -- -D warnings` | VERIFIED (pass) |
| Tests: `cargo test --all-targets --all-features` | VERIFIED (13 passed, 0 failed) |
| GitHub Actions CI on `ubuntu-latest` | VERIFIED (run 50699908874 passed for revision `ff227c76654414e265d463caec81c989da6a58ba`) |
| Windows builds/tests | NOT_EXECUTED (no Windows runner configured) |

## Known limitations and non-claims

- The crate models the daemon protocol in-process; no real network listener, wire transport or remote deployment exists.
- End-to-end remote IDE sessions and cross-host testing are NOT_EXECUTED.
- Linux CI passed on GitHub Actions; Windows and other non-host platforms are NOT_EXECUTED.


## Scope and ownership

Owns remote workspace transport and lifecycle.

## Planned capabilities

- Authenticated workspace access and remote PTYs
- File synchronization and revision checks
- Reconnect, cancellation and resource limits

## Security and correctness requirements

Authenticate endpoints, scope workspace access, validate host identity and fence stale sessions; do not silently reconnect to a different host.

## Qualification criteria

Test reconnect, unauthorized workspace access, interrupted file transfer and PTY cleanup. Record exact revisions, commands, platform and actual outcomes. Unexecuted checks remain NOT_EXECUTED.

## First implementation milestone

Reconnect to a fixture workspace without losing session identity.

## Ecosystem

- [Desktop IDE](https://github.com/atto-studio/atto-studio.rs): first-class source, agent chat and terminal tabs.
- [Harness](https://github.com/atto-studio/atto-harness.rs) and [agent runtime](https://github.com/atto-studio/atto-agent.rs): reusable headless execution.
- [Protocol](https://github.com/atto-studio/atto-studio-protocol.rs): versioned internal contracts.
- [Atto language and tooling](https://github.com/atto-lang): canonical syntax, compiler, indexing and developer services.

## Engineering principles

Local-first, model-independent, explicit permissions, bounded resources, recoverable state and reproducible evidence. Keep desktop components in one Rust workspace. Target macOS, Linux and Windows where applicable; platform support must be demonstrated by tests.

## Development roadmap

1. Establish repository documentation (this pass).
2. Define interfaces, architecture, fixtures and minimal buildable scaffolding.
3. Implement and qualify the first milestone with executable positive and negative tests.

## Contributing

Use focused pull requests with tests and documented limitations. Do not claim support without execution evidence. Licensing and contribution policies will be established separately. Public visibility is not a license grant. Report suspected vulnerabilities privately to maintainers; a dedicated disclosure channel is pending. Never commit credentials or private source.
