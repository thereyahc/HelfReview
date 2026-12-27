# Review pipeline

Implemented mainly in `src/review.rs` (`analyze`) and `src/worker.rs` (`run`).

## 1. Gather

The changed files and their diffs are fetched. GitHub and GitLab provide a repository archive, which is unpacked in
memory (files up to 400 KB, 30 MB and 5,000 files in total; binaries skipped). Bitbucket files are fetched one by one.

## 2. Secret scan

Every line of every changed file, including ignored paths, is matched against local patterns: cloud and platform
keys, private keys, passwords in URLs and hardcoded credentials. Matches become findings. All text sent to models
is redacted, and the whole body of a private key is hidden. Detection is pattern based and can miss secrets.

## 3. Build the prompt

For each file: the full redacted content with added lines marked, the diff, and **related code**. `context.rs`
collects identifiers from changed lines and the enclosing function or class, then finds definitions and usages in
other files. This is a text-based heuristic, not a compiler.

Content is split into batches of 120,000 characters, at most 8 per pull request. Anything beyond that is listed as
skipped and marks the review incomplete.

## 4. Find

Every model receives every batch. Candidates that point at a file or line the model was not shown are dropped.
Candidates of the same category within two lines are merged. The category is derived from the CWE when known.

## 5. Suppressions

Candidates covered by a suppression are marked and not sent to the vote.

## 6. Vote

Every model judges every remaining candidate without seeing who reported it.

| Votes | Verdict |
|---|---|
| more real than false | confirmed |
| equal | disputed |
| two or more false (majority), or the only model says false | rejected |
| one false and nothing else, with several models; or no votes | unverified |

For each batch at least two models (or the only one) must answer; otherwise the review is incomplete.

## 7. Publish

If the pull request head moved during the analysis, the result is discarded and the new commit is queued.
Otherwise a summary and inline comments are posted. An inline comment needs a line visible in the diff, a severity
at or above the policy and no earlier comment for the same finding. At most 25 are posted per run.

## 8. Gate

| Condition | Status |
|---|---|
| Advisory policy | success |
| An open finding at or above the level (new code, or also existing code if enabled) | failure |
| No blocking finding but the review is incomplete | failure |
| Otherwise | success |

Suppressing, reopening or restoring recomputes the status without calling the models.

## Incremental reviews

A hash of each file's content and diff is stored. If it is unchanged, the earlier model findings are reused. This
happens only if the earlier review was complete and used the same model names. A new commit in file A does not
re-analyse unchanged file B, even if A affects it; use **Review from scratch** for that.

## Untrusted input

Pull request content is treated as data: prompts tell the models to ignore instructions in it, invented locations
are dropped, and model text is sanitized so it cannot mention people or trigger platform slash commands. This lowers
the risk of prompt injection but cannot remove it: code written to mislead a model might still cause a missed finding.
