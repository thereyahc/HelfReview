# Data model

SQLite in WAL mode. The schema is in `src/db.rs` and is created at startup. There is no migration system yet.

```mermaid
erDiagram
  users ||--o{ sessions : has
  repos ||--o{ prs : has
  repos ||--o{ commits : has
  repos ||--o{ jobs : has
  repos ||--o{ suppressions : has
  repos ||--o{ events : has
  repos ||--o{ fixes : has
```

| Table | Content |
|---|---|
| `users`, `sessions` | Argon2 password hashes, roles, hashed session tokens |
| `repos` | Platform, name, policy JSON |
| `prs`, `commits` | Cached platform data |
| `jobs` | Review queue and result JSON, tokens, duration |
| `posted` | Findings already commented inline |
| `suppressions`, `restored` | Human decisions |
| `events`, `audit` | History |
| `fixes` | Proposed patches, votes, pull request URL |
| `commands`, `comment_polls` | Which comments were processed |
| `models`, `settings` | Model connections, platform connections, general settings |

## Encryption

| Data | At rest |
|---|---|
| Git tokens, model API keys | AES-256-GCM, key in `<DB_PATH>.key` (mode 0600) |
| Passwords | Argon2 hash |
| Session tokens | SHA-256 hash |
| Notification webhook URL | **Plain text** |
| Findings, code snippets, proposed diffs | **Plain text** |

Protect the data volume. Anyone who can read both the database and the key file can decrypt the stored secrets.
