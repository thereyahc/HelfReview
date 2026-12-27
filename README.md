# HelfReview

AI security review for every pull request on **GitHub**, **GitLab** and **Bitbucket Cloud**, with your own model
API keys. One small Rust service with a dashboard. No webhooks, pipeline files or public address needed.

![Dashboard](docs/images/dashboard.png)

## Documentation

[Why HelfReview](docs/overview.md) · [Getting started](docs/getting-started.md) · [User guide](docs/user-guide.md) ·
[Architecture](docs/architecture.md) · [Code reference](docs/code-reference.md) · [All documents](docs/README.md)

## Quick start

```bash
docker compose up -d --build
```

Open http://localhost:8000. Everything else happens there, without restarting anything:

1. Create the administrator account (shown once).
2. **Integrations**: connect GitHub, GitLab or Bitbucket with an access token.
3. **AI Models**: connect 1 to 5 models (OpenAI, Anthropic, Google Gemini, Azure OpenAI or any OpenAI
   compatible endpoint) and press **Test**.
4. **Repositories**: add a repository. Its open pull requests are reviewed within a minute or so.

| Platform | Token |
|---|---|
| GitHub / Enterprise | Fine-grained: Contents and Pull requests read and write, Commit statuses read and write |
| GitLab / self-managed | Project or group access token, `api` scope, Developer role or higher |
| Bitbucket Cloud | Repository read and write, pull request read and write; repository admin for comment commands |

## How a review works

Every model reads the whole content of each changed file, the diff (including removed lines) and related code
from other files, using the OWASP Top 10:2025. Then every model votes on every candidate without knowing who
reported it. With two or more models, one model alone can never discard a finding. Secrets are detected locally
and redacted before anything is sent to a model.

Results are posted as a summary and inline comments, and set the `helfreview/security` status. Choose **Block
merge on** for a repository and require that status in branch protection to gate merges.

## Triage

- `/fp ID reason`: false positive. `/suppress ID [30d] reason`: accepted risk. `/reopen ID`: undo.
  The same actions are in the dashboard, and each one is written to the pull request.
- A suppression is tied to the **code**, not the line number. It stays when lines move or are re-indented and
  ends when the code changes. It can also cover one category in a whole file.
- False positives are given to the models as examples in later reviews of the same repository.
- **Suggest fix** has one model write a patch and the others review it; **Create fix PR** opens it.
  Nothing changes in Git without that click.
- After new commits only the files that changed are reviewed again. **Review from scratch** reviews everything.
- **Reports** exports findings as CSV or PDF.

## Operations

- Data lives in the `helfreview` volume: an SQLite database and, beside it, the key that encrypts tokens and API
  keys. **Back up both together.** `docker compose down -v` deletes them.
- Run one instance; it is not designed for horizontal scaling.
- For a team, put it behind an HTTPS reverse proxy and set the dashboard address under **Settings**.
- Code from pull requests is sent to the model providers you connect. Check their terms.
- AI review can miss problems and can be wrong. It does not replace human review, tests or scanners.

## Publishing a release

```bash
git init -b main && git add . && git commit -m "HelfReview 1.0.0"
git remote add origin git@github.com:YOUR-NAME/helfreview.git
git push -u origin main
git tag v1.0.0 && git push origin v1.0.0   # builds and publishes ghcr.io/YOUR-NAME/helfreview
```

No license file is included: add the one you want before making the repository public.

## Development

```bash
cargo test && cargo clippy --all-targets -- -D warnings
```
