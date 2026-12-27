# Getting started

## Requirements

- Docker with Compose
- An access token for GitHub, GitLab or Bitbucket Cloud
- At least one AI model: an API key, or a local OpenAI-compatible server
- Outbound HTTPS from the server to the Git platform and the model providers

## Install

```bash
docker compose up -d --build
```

Open <http://localhost:8000>. The port is bound to `127.0.0.1` only.

## First review

1. **Create the administrator account.** This screen appears only while no user exists.
2. **Integrations**: connect a Git platform ([token permissions](integrations.md)).
3. **AI Models**: add a model and press **Test**.
4. **Repositories**: add `owner/repository` and choose the policy.
5. Open a pull request. It is picked up at the next check (60 seconds by default); **Sync now** does it immediately.

To gate merges, set **Block merge on** and require the `helfreview/security` status in your platform's branch
protection. HelfReview reports the status; the platform enforces it.

## Environment variables

All are optional. Daily configuration happens in the dashboard.

| Variable | Default | Purpose |
|---|---|---|
| `DB_PATH` | `helfreview.db` (`/data/helfreview.db` in Docker) | Database file; the key file is `<DB_PATH>.key` |
| `PUBLIC_URL` | `http://localhost:8000` | Dashboard address used in links, until set under **Settings** |
| `ADMIN_USERNAME`, `ADMIN_PASSWORD` | unset | Create the first administrator at startup |
| `RUST_LOG` | `info` | Log filter |
| `BIND`, `PORT` | `127.0.0.1`, `8000` | Published address (Compose only) |
| `HELFREVIEW_IMAGE` | `helfreview:latest` | Image name (Compose only) |

## Without Docker

```bash
cargo build --release
./target/release/helfreview serve --listen 127.0.0.1:8000
HELFREVIEW_PASSWORD='a-long-password' ./target/release/helfreview create-user alice --role member
```

## Operating it

- **Update:** replace the source and run `docker compose up -d --build`. The data volume is kept.
- **Backup:** copy the database **and** its `.key` file together. Without the key, stored tokens must be re-entered.
- **Health check:** `GET /healthz`.
- **Logs:** `docker compose logs -f`.
- **Scale:** run exactly one instance.
