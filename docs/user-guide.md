# User guide

## Pages

| Page | Content |
|---|---|
| Dashboard | Open pull requests and findings, categories, review time, token use |
| Pull requests | Every known pull request and its review state |
| Findings | All findings, filterable by severity, status and text |
| Suppressions | What is currently silenced, why, by whom and until when |
| Reports | CSV and PDF export of the filtered findings |
| Repositories | Monitored repositories and their policy |
| AI Models | Up to five model connections |
| Integrations | Git platform tokens |
| Settings | Dashboard address, check interval, notification webhook, users, audit log |

## Severity and verdict

Severity is `critical`, `warning` or `suggestion`.

| Verdict | Meaning |
|---|---|
| Confirmed | More models voted real than false positive |
| Disputed | The vote is tied |
| Not verified | No votes, or a single "false positive" vote among several models |
| Rejected | Judged a false positive; never posted, but it can be restored |
| Secret scanner match | Found by a local pattern, not voted on |
| Restored by a person | A rejected candidate someone brought back |
| Suppressed | Covered by an existing suppression |

## Acting on a finding

From the dashboard, or by writing a comment on the pull request:

```text
/fp 1a2b3c4d this value is a constant, not user input
/suppress 1a2b3c4d 30d accepted until the legacy endpoint is removed
/reopen 1a2b3c4d
```

- The ID is shown with each finding. A command must be the start of the comment, and `/fp` and `/suppress` need a reason.
- Only users with write access can run commands. A repository can forbid authors from suppressing their own findings.
- Commands are read at the next check, not instantly.
- Every dashboard action is also written on the pull request.

## How suppression matches code

![Suppressions](images/suppressions.png)

A suppression belongs to one repository and one file path.

- **This code:** matches the content of the line, ignoring spaces and indentation. Line numbers do not matter.
  It ends when the line changes. Note that it covers **any** finding on an identical line in that file.
- **This category in this file** (dashboard only): matches every finding of that OWASP category in the file.
- An optional duration makes it expire. A renamed file is a new path.

## Fixes

1. **Suggest fix**: a model writes a small patch and the other models review it.
2. Read the diff and the votes.
3. **Create fix PR** (only for approved patches): opens a pull request against the reviewed branch.

A fix is refused if the pull request changed since the review, if it comes from a fork, or if the patch would add a
secret or hidden control characters. Test it before merging.

## Reviews

- New commits are reviewed automatically. Draft pull requests are not.
- **Review from scratch** re-analyses every file; use it after changes that affect unchanged files.
- A review marked incomplete could not see or verify everything. With merge blocking on, it does not pass.

## Repository policy

| Setting | Default | Meaning |
|---|---|---|
| Review new commits automatically | on | |
| Post inline comments from | Suggestion | Lowest severity commented inline |
| Block merge on | Critical in the dialog | Or advisory only |
| Block on existing code | on | Also block on problems the pull request did not introduce |
| Authors may suppress | on | Applies to commands on the pull request |
| Ignored files | lock files, minified, vendored | Not sent to models; secrets are still searched |
| Team guidelines | empty | Extra instructions for the models |
| Learn from false positives | on | |
| Incremental review | on | |

## Roles

| Role | Can |
|---|---|
| viewer | Read the dashboard and export reports |
| member | Also sync, review, act on findings, create fixes |
| admin | Also manage repositories, models, integrations, settings and users |

## Notifications

A Slack or Teams incoming webhook under **Settings** receives a message when a review has open critical findings.
