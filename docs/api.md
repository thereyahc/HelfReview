# HTTP API

The dashboard is the only intended client. The API is not versioned and may change between releases.

Authentication: `Authorization: Bearer <token>` from `/api/login`; tokens last 12 hours. Errors are
`{"error": "message"}`. Request bodies are JSON, at most 1 MB.

```bash
TOKEN=$(curl -s localhost:8000/api/login -H 'content-type: application/json' \
  -d '{"username":"admin","password":"your-password"}' | jq -r .token)
curl -s localhost:8000/api/overview -H "authorization: Bearer $TOKEN"
```

| Method and path | Role | Body / result |
|---|---|---|
| `GET /healthz` | public | `ok` |
| `GET /api/state` | public | `needs_setup`, `version` |
| `POST /api/setup` | public, once | `username`, `password` |
| `POST /api/login` | public | `username`, `password` → `token`, `role` |
| `POST /api/logout` | signed in | |
| `GET /api/overview` | signed in | Repositories, pull requests with results, commits, suppressions, totals |
| `POST /api/sync` | member | → `errors` |
| `POST /api/review` | member | `repo_id`, `number` |
| `POST /api/findings/action` | member | `job_id`, `fingerprint`, `action` (`comment`, `suppress`, `reopen`, `restore`), `reason` (`false_positive`, `accepted_risk`), `note`, `scope` (`code`, `file`), `days` |
| `DELETE /api/suppressions/{id}` | member | |
| `POST /api/fix/propose` | member | `job_id`, `fingerprint` → `approved` |
| `POST /api/fix/create` | member | `fix_id` → `url` |
| `GET, POST /api/models` | admin | `id?`, `name`, `provider`, `base_url`, `model`, `api_key` |
| `DELETE /api/models/{id}`, `POST /api/models/{id}/test` | admin | |
| `GET /api/connections` | admin | Status without tokens |
| `POST, DELETE /api/connections/{host}` | admin | `url`, `email`, `token` |
| `POST /api/repos` | admin | `host`, `name`, `policy` (create or update) |
| `DELETE /api/repos/{id}` | admin | |
| `GET, POST /api/settings` | admin | `public_url`, `notify_url` (`-` removes), `poll_seconds` |
| `GET, POST /api/users`, `DELETE /api/users/{id}` | admin | `username`, `password`, `role` |
| `GET /api/audit` | admin | Latest 200 entries |

`provider` is `openai`, `anthropic`, `gemini`, `azure` or `compatible`; `host` is `github`, `gitlab` or `bitbucket`.
