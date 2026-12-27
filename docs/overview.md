# Overview

HelfReview is a self-hosted service that reviews every pull request on GitHub, GitLab or Bitbucket Cloud for
security problems, using AI models that you connect with your own API keys.

![Dashboard](images/dashboard.png)

*Screenshots show demonstration data.*

## Why it is needed

- **Code arrives faster than it can be reviewed.** Reviewers focus on whether a change works; security is
  easy to skim past, especially in large pull requests.
- **Pattern scanners see patterns, not intent.** A missing ownership check (IDOR), a removed validation or
  untrusted data that travels through three files often matches no rule.
- **Late findings are expensive.** A problem found in the pull request is fixed by the person who still has
  the context. The same problem found after release needs triage, a new change and a new deployment.
- **Noise kills tools.** When the same false positive returns on every push, people stop reading.
- **Organizations want to choose their AI provider.** HelfReview calls your provider with your key; there is
  no HelfReview cloud in between.

HelfReview does not replace scanners, tests or human review. It adds a reviewer that reads every pull request.

## Features

| Feature | What it does |
|---|---|
| Automatic PR review | Polls the Git platform; no webhook, pipeline change or public address |
| Whole-file and cross-file analysis | Reads changed files in full, the diff (also removed lines) and related code |
| OWASP Top 10:2025 | Every finding has a category, usually a CWE, an explanation and a remediation |
| Multi-model verification | 1 to 5 models find issues, then all of them vote on every candidate |
| Secret detection | Local pattern scanner; matches are redacted before code is sent to a model |
| Inline comments and merge status | Comments on the changed lines and a `helfreview/security` commit status |
| Suppression by code | A dismissed finding stays dismissed when lines move; it returns when the code changes |
| Learning from false positives | Earlier false positives are given to the models as examples |
| Incremental review | After new commits, only changed files are analysed again |
| Reviewed automatic fixes | One model writes a patch, others review it, a person opens the pull request |
| Reports and audit log | CSV and PDF export; every decision records who, when and why |

![Pull request detail](images/pull-request.png)

## For developer teams

| Pain | With HelfReview | What you gain |
|---|---|---|
| Security feedback comes days later | Comments appear on the pull request, usually within minutes | Fix while the code is fresh |
| "Critical issue" with no explanation | Each finding says how it can be exploited and how to fix it | Less research, and people learn as they work |
| The same false positive again and again | `/fp ID reason` once | Less noise, less friction |
| Arguing with a tool in another system | Commands are pull request comments | No context switch |
| Writing the fix from scratch | **Suggest fix**, review the diff, **Create fix PR** | Faster remediation, with a person in control |
| Waiting for a re-scan of everything | Incremental review | Shorter waits and lower token cost |

## For security teams

| Need | With HelfReview | What you gain |
|---|---|---|
| Coverage of every change | All open, non-draft pull requests of added repositories are reviewed | A consistent first line of review |
| Enforceable policy | Per-repository **Block merge on** level plus branch protection | Risky changes can be stopped before merge |
| One view across platforms | GitHub, GitLab and Bitbucket in one dashboard | No collecting results by hand |
| Accountable risk acceptance | Suppressions require a reason, can expire and can be removed | Documented, reversible decisions |
| Evidence for audits | Audit log, pull request comments, CSV and PDF reports | Traceability |
| Control over data and vendors | Self-hosted, your own model keys, or a local model | Code goes only to the providers you choose |
| Less dependence on one model | Models verify each other | A single model cannot discard a finding when two or more are connected |

## Where it fits

```mermaid
flowchart LR
  A[Developer opens a pull request] --> B[HelfReview reviews it]
  B --> C[Inline comments and status]
  C --> D{Blocking finding?}
  D -- yes --> E[Fix, or suppress with a reason]
  E --> B
  D -- no --> F[Human review and your CI]
  F --> G[Merge]
```

## What it is not

- Not a dependency, container or infrastructure scanner.
- Not a penetration test, and not proof that code is secure. AI can miss problems and report wrong ones.
- Not a hosted SaaS. You run one instance yourself.
