# Development

## Build and test

```bash
cargo build
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Unit tests live beside the code. `tests/e2e.rs` starts fake GitHub, GitLab and Bitbucket servers and fake model
endpoints, then runs setup, review, comments, status, fix, command, suppression and incremental scenarios.
No network or API key is needed. The fakes do not guarantee that real platforms behave identically.

## Release

The workflow in `.github/workflows/ci.yml` tests every pull request and push to `main`. A tag such as `v1.0.0` also
publishes `ghcr.io/<owner>/<repo>`. Enable **Private vulnerability reporting** in the repository settings so the
instructions in [Security](security.md) work.

## Extending

| To add | Change |
|---|---|
| A model provider | `Provider`, `request` and `parse` in `llm.rs`; the provider list in `index.html` |
| A Git platform | `Kind` and every `match` in `hosts.rs`; loops over the kinds in `web.rs`; the UI |
| A secret pattern | `SECRETS` in `review.rs` |
| A CWE mapping | `CWES` in `owasp.rs` |
| A policy setting | `Policy` with a default, its use, and the repository dialog |
| An endpoint | A handler and route in `web.rs`, with a role check |
| A column | `SCHEMA` in `db.rs`, plus a manual migration for existing installations |

Add a test with each change, and keep user-facing text in English.
