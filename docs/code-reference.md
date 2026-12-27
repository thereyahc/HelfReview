# Code reference

```text
src/
  main.rs      command line
  lib.rs       module list
  config.rs    environment variables
  web.rs       HTTP API and dashboard delivery
  worker.rs    polling, queue, review orchestration
  review.rs    analysis, voting, suppression, comments, gate
  context.rs   cross-file context
  diff.rs      unified diff parsing
  owasp.rs     OWASP Top 10:2025 and CWE mapping
  actions.rs   decisions on findings and PR commands
  fix.rs       automatic fixes
  hosts.rs     GitHub, GitLab, Bitbucket client
  llm.rs       model provider client
  store.rs     encrypted configuration
  db.rs        SQLite schema, users, sessions, queue
static/index.html   dashboard
tests/e2e.rs        end-to-end tests
```

## Entry point

**`main.rs`** provides `serve` (open database and vault, bootstrap, start workers, serve HTTP) and `create-user`.
**`config.rs`** reads environment variables once; nothing is read from pull requests.

## Web layer: `web.rs`

`App` holds configuration, database, vault and the login failure counter. The `User` extractor resolves a bearer
token to a session; `member()` and `admin()` enforce roles. `router()` lists all routes and sets the content
security policy. See [HTTP API](api.md).

## Orchestration: `worker.rs`

| Item | Purpose |
|---|---|
| `start` | Spawns two workers and the poller |
| `sync_repo`, `sync_all` | Save pull requests and commits, enqueue reviews, read commands |
| `poll_commands` | Runs each new command comment once |
| `gather` | Downloads diffs, file contents and repository context |
| `run`, `work_once` | Execute one job, handle retries and superseded commits |
| `request_review` | Manual full review |
| `regate` | Recompute the status after a decision |

## Analysis: `review.rs`

| Item | Purpose |
|---|---|
| `Policy` | Per-repository settings |
| `Finding`, `Vote`, `Outcome` | Result types, stored as JSON |
| `analyze` | The whole pipeline |
| `Suppression::covers` | Whether a finding is silenced |
| `redact`, `redact_lines`, `sanitize` | Protect secrets and clean model text |
| `ask` | One model request expecting JSON, with one retry |
| `comments`, `render_summary`, `gate` | Pull request output |

**`context.rs`**: `unpack` reads the archive without writing to disk; `symbols` extracts names; `related` returns
snippets, definitions first. **`diff.rs`**: `lines` maps a patch to new-file line numbers; `parse_unified` splits
Bitbucket's full diff. **`owasp.rs`**: categories, CWE mapping, labels, links and default remediation.

## Decisions: `actions.rs`

`apply` comments on the pull request first; if that fails, nothing changes. It then updates suppressions or restored
findings, writes the event and audit records and regates. `parse_command` and `run_command` handle `/fp`,
`/suppress` and `/reopen`, including permission checks.

## Fixes: `fix.rs`

`propose` asks models in turn to write line edits and the others to approve (majority), with one revision.
`locate` matches edits to the real lines and rejects oversized, overlapping or unsafe ones; `apply` preserves line
endings; `diff` renders a redacted diff. Files over 120,000 bytes are not fixed automatically.

## External clients

**`hosts.rs`**: `Host` is one client with a branch per `Kind`. It lists pull requests and commits, reads diffs and
files, posts reviews, sets statuses, checks permissions, and creates branches and pull requests. `request` refuses
to send credentials outside the configured base URL.

**`llm.rs`**: `Llm::chat` builds the provider-specific request, retries on rate limit and server errors, rejects
truncated or empty answers and reports token use. Redirects are disabled.

## Storage

**`store.rs`**: `Vault` (AES-256-GCM) and validated read/write of connections, models and suppressions.
**`db.rs`**: schema, parameterized queries, Argon2 passwords, hashed session tokens, job queue and audit log.

## Dashboard: `static/index.html`

Plain JavaScript, no framework or build step. `el()` builds DOM nodes (text is inserted as text, not HTML), one
function renders each page, and the URL hash selects it. CSV is generated in the browser; PDF uses the print dialog.
