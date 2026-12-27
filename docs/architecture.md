# Architecture

One Rust binary: HTTP server, dashboard, background workers and an embedded SQLite database.

```mermaid
flowchart TB
  Browser -->|JSON API| web
  subgraph HelfReview
    web[web.rs: API, auth, roles]
    worker[worker.rs: poller and 2 review workers]
    review[review.rs: analysis, votes, gate]
    actions[actions.rs: decisions and commands]
    fix[fix.rs: patches]
    store[store.rs: settings and vault]
    db[(SQLite)]
    hosts[hosts.rs]
    llm[llm.rs]
  end
  web --> actions & fix & store
  worker --> review & actions
  review --> llm
  fix --> llm
  actions --> hosts
  worker --> hosts
  store --> db
  web --> db
  worker --> db
  hosts --> Git[GitHub, GitLab, Bitbucket]
  llm --> AI[Model providers]
```

## Lifecycle of a review

```mermaid
sequenceDiagram
  participant P as Poller
  participant Q as Job queue
  participant W as Worker
  participant G as Git platform
  participant M as Models
  P->>G: list pull requests
  P->>Q: enqueue new head commit
  W->>Q: claim job
  W->>G: status pending, fetch diff and files
  W->>M: find (every model)
  W->>M: vote (every model)
  W->>G: check head is unchanged
  W->>G: post comments and final status
  W->>Q: store outcome
```

## Design decisions

| Decision | Reason | Trade-off |
|---|---|---|
| Polling instead of webhooks | Works behind a firewall with nothing to configure | Up to one interval of delay |
| SQLite, one process | Simple to install and back up | No horizontal scaling |
| Models called directly | Customer keys, no gateway required | Each provider dialect is maintained in `llm.rs` |
| Configuration stored in the database | Changes apply without restart | The key file must be backed up |
| Single HTML file, no build step | Nothing to bundle, strict origin policy | All UI code is in one file |
| Fix pull requests only on request | No automatic changes to source code | A person has to click |

## Background processing

- One poller runs every `poll_seconds` (30 to 3600, default 60).
- Two workers take jobs from the `jobs` table. There is one job per pull request head commit; queued jobs for
  older commits are superseded.
- A failed job is tried three times with growing delays, then the commit status is set to error.
- Jobs that were running when the process stopped are queued again at startup.
