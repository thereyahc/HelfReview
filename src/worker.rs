//! Background review queue and repository polling.
use anyhow::{Context, Result};
use rusqlite::params;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::actions::{self, Writer};
use crate::context::{self, Repository};
use crate::db::{now, utc};
use crate::hosts::{Host, Kind, Pr, Status};
use crate::review::{self, Finding, Input, Outcome, Policy, Severity, SourceFile, Suppression};
use crate::web::App;

/// The changed files with their full content, and the rest of the repository for context.
pub async fn gather(host: &Host, number: u64, sha: &str) -> Result<(Vec<SourceFile>, Repository)> {
    let diffs = host.files(number).await?;
    let mut repo = match host.snapshot(sha).await {
        Ok(Some(archive)) => context::unpack(&archive)?,
        Ok(None) => Repository::new(),
        // Changed files then have no content, which marks the review incomplete.
        Err(e) => {
            tracing::warn!("could not download the repository: {e:#}");
            Repository::new()
        }
    };
    if host.kind == Kind::Bitbucket {
        // No archive API: fetch the changed files, then a bounded number of other source files.
        let mut paths: Vec<String> = diffs
            .iter()
            .filter(|f| !f.deleted)
            .map(|f| f.path.clone())
            .collect();
        match host.source_paths(sha, 150).await {
            Ok(others) => {
                let others: Vec<String> =
                    others.into_iter().filter(|p| !paths.contains(p)).collect();
                paths.extend(others);
            }
            Err(e) => tracing::warn!("could not list the repository: {e:#}"),
        }
        for path in paths {
            match host.file(&path, sha).await {
                Ok(text) if !text.contains('\0') => {
                    repo.insert(path, text);
                }
                Ok(_) => {}
                Err(e) => tracing::warn!("could not read {path}: {e:#}"),
            }
        }
    }
    let files = diffs
        .into_iter()
        .map(|f| SourceFile {
            content: repo.get(&f.path).filter(|_| !f.deleted).cloned(),
            path: f.path,
            old_path: f.old_path,
            patch: f.patch,
            incomplete: f.incomplete,
            deleted: f.deleted,
        })
        .collect();
    Ok((files, repo))
}

pub struct Repo {
    pub id: i64,
    pub name: String,
    pub policy: Policy,
    pub host: Host,
}

/// Findings that still need attention.
pub fn open_findings(findings: &[Finding], suppressions: &[Suppression]) -> Vec<Finding> {
    findings
        .iter()
        .filter(|f| review::suppressed(f, suppressions).is_none())
        .cloned()
        .collect()
}

impl App {
    pub fn repo(&self, id: i64) -> Result<Repo> {
        let row = self
            .db
            .one("SELECT * FROM repos WHERE id=?", [id])?
            .context("unknown repository")?;
        let name = row["name"].as_str().unwrap_or("").to_string();
        let kind = Kind::parse(row["host"].as_str().unwrap_or(""))?;
        Ok(Repo {
            id,
            policy: serde_json::from_str(row["policy"].as_str().unwrap_or("{}"))?,
            host: self.host(kind, &name)?,
            name,
        })
    }

    pub fn save_pr(&self, repo_id: i64, p: &Pr) -> Result<()> {
        self.db.exec(
            "INSERT OR REPLACE INTO prs VALUES(?,?,?,?,?,?,?,?,?,?)",
            params![
                repo_id,
                p.number as i64,
                p.title,
                p.author,
                p.state,
                p.branch,
                p.sha,
                p.url,
                utc(&p.updated_at),
                p.draft
            ],
        )?;
        Ok(())
    }

    /// Picks up new commits and pull request commands. No webhook or public address is needed.
    pub async fn sync_repo(&self, id: i64) -> Result<()> {
        let repo = self.repo(id)?;
        let review = repo.policy.auto_review && !self.models()?.is_empty();
        let mut open = Vec::new();
        for pr in repo.host.list_prs(100).await? {
            self.save_pr(id, &pr)?;
            if pr.state == "open" {
                open.push(pr.number);
                if review && !pr.draft {
                    self.db.enqueue(id, pr.number, &pr.sha, false)?;
                }
            }
        }
        for c in repo.host.list_commits(100).await? {
            self.db.exec(
                "INSERT OR REPLACE INTO commits VALUES(?,?,?,?,?,?)",
                params![repo.id, c.sha, c.message, c.author, utc(&c.date), c.url],
            )?;
        }
        self.poll_commands(&repo, &open).await
    }

    /// `/fp`, `/suppress` and `/reopen` written on pull requests. Each comment runs at most once.
    async fn poll_commands(&self, repo: &Repo, open: &[u64]) -> Result<()> {
        // A little overlap, so clock differences cannot lose a comment.
        let next = (chrono::Utc::now() - chrono::Duration::minutes(2))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();
        self.db.exec(
            "INSERT OR IGNORE INTO comment_polls VALUES(?,?,?)",
            params![repo.id, next, next],
        )?;
        let poll = self
            .db
            .one("SELECT * FROM comment_polls WHERE repo_id=?", [repo.id])?
            .context("comment poll")?;
        let start = poll["start"].as_str().unwrap_or("");
        // GitLab and Bitbucket are asked per pull request, so only for reviewed ones.
        let mut reviewed = Vec::new();
        for &n in open {
            if self
                .db
                .one(
                    "SELECT 1 AS x FROM jobs WHERE repo_id=? AND number=? AND status='done'",
                    params![repo.id, n as i64],
                )?
                .is_some()
            {
                reviewed.push(n);
            }
        }
        for c in repo
            .host
            .comments_since(poll["cursor"].as_str().unwrap_or(""), &reviewed)
            .await?
        {
            // Old comments that were edited are not new commands.
            if utc(&c.created_at).as_str() < start || actions::parse_command(&c.body).is_none() {
                continue;
            }
            let author = repo.host.get_pr(c.number).await?.author_id;
            if self.db.exec(
                "INSERT OR IGNORE INTO commands VALUES(?,?)",
                params![repo.id, c.id],
            )? == 0
            {
                continue;
            }
            let writer = Writer {
                id: &c.user,
                name: &c.name,
            };
            actions::run_command(self, repo.id, c.number, &author, writer, &c.body).await;
        }
        self.db.exec(
            "UPDATE comment_polls SET cursor=? WHERE repo_id=?",
            params![next, repo.id],
        )?;
        Ok(())
    }

    pub async fn sync_all(&self) -> Vec<String> {
        let mut errors = Vec::new();
        for row in self
            .db
            .query("SELECT id,host,name FROM repos", [])
            .unwrap_or_default()
        {
            if let Err(e) = self.sync_repo(row["id"].as_i64().unwrap_or(0)).await {
                let msg = format!(
                    "{}:{}: {e:#}",
                    row["host"].as_str().unwrap_or(""),
                    row["name"].as_str().unwrap_or("")
                );
                tracing::warn!("sync failed: {msg}");
                errors.push(msg);
            }
        }
        errors
    }

    /// A review requested by a person: the whole pull request, from scratch.
    pub async fn request_review(&self, repo_id: i64, number: u64) -> Result<&'static str> {
        let repo = self.repo(repo_id)?;
        let pr = repo.host.get_pr(number).await?;
        self.save_pr(repo_id, &pr)?;
        if pr.state != "open" {
            return Ok("The pull request is not open");
        }
        anyhow::ensure!(
            !self.models()?.is_empty(),
            "connect an AI model first (AI Models page)"
        );
        if !self.db.enqueue(repo_id, number, &pr.sha, true)? {
            return Ok("A review is already queued");
        }
        self.db.exec(
            "UPDATE jobs SET full=1 WHERE repo_id=? AND number=? AND sha=?",
            params![repo_id, number as i64, pr.sha],
        )?;
        Ok("queued")
    }

    pub fn pr_link(&self, repo_id: i64, number: u64) -> String {
        format!("{}/#pr-{repo_id}-{number}", self.link())
    }

    /// Status failures are logged, not fatal. A required check then stays unmet.
    pub async fn status(&self, repo: &Repo, sha: &str, status: Status, text: &str) {
        if let Err(e) = repo.host.set_status(sha, status, text, &self.link()).await {
            tracing::warn!("could not set commit status for {}: {e:#}", repo.name);
        }
    }

    async fn notify(&self, repo: &Repo, pr: &Pr, critical: usize) {
        let url = self.setting("notify_url").unwrap_or_default();
        if url.is_empty() || critical == 0 {
            return;
        }
        let text = format!(
            "HelfReview: {critical} critical finding(s) in {} #{} {}",
            repo.name, pr.number, pr.url
        );
        if let Err(e) = reqwest::Client::new()
            .post(url)
            .timeout(Duration::from_secs(20))
            .json(&json!({"text": text}))
            .send()
            .await
        {
            tracing::warn!("notification failed: {}", e.without_url());
        }
    }

    /// What people called a false positive here, newest first.
    fn false_positives(&self, repo_id: i64) -> Result<Vec<String>> {
        Ok(self
            .db
            .query(
                "SELECT title,path,snippet,note FROM suppressions WHERE repo_id=? AND reason='false_positive' ORDER BY id DESC LIMIT 30",
                [repo_id],
            )?
            .iter()
            .map(|r| {
                let get = |k: &str| r[k].as_str().unwrap_or("").replace('\n', " ");
                format!(
                    "{} in {}: `{}`. Reason given: {}",
                    get("title"),
                    get("path"),
                    get("snippet"),
                    get("note").chars().take(300).collect::<String>()
                )
            })
            .collect())
    }

    async fn run(
        &self,
        repo: &Repo,
        number: u64,
        sha: &str,
        full: bool,
    ) -> Result<Option<Outcome>> {
        let pr = repo.host.get_pr(number).await?;
        if pr.state != "open" || pr.sha != sha {
            if pr.state == "open" {
                self.db.enqueue(repo.id, number, &pr.sha, false)?;
            }
            return Ok(None);
        }
        self.status(repo, sha, Status::Pending, "Review in progress")
            .await;
        let (files, snapshot) = gather(&repo.host, number, sha).await?;
        let previous: Option<Outcome> = if full || !repo.policy.incremental {
            None
        } else {
            self.db
                .one(
                    "SELECT outcome FROM jobs WHERE repo_id=? AND number=? AND outcome IS NOT NULL ORDER BY finished DESC, id DESC LIMIT 1",
                    params![repo.id, number as i64],
                )?
                .and_then(|r| serde_json::from_str(r["outcome"].as_str()?).ok())
        };
        let suppressions = self.suppressions(repo.id)?;
        let examples = self.false_positives(repo.id)?;
        let mut out = review::analyze(
            &self.models()?,
            Input {
                title: &pr.title,
                files: &files,
                repo: &snapshot,
                policy: &repo.policy,
                suppressions: &suppressions,
                examples: &examples,
                previous: previous.as_ref(),
            },
        )
        .await?;
        let head = repo.host.get_pr(number).await?.sha;
        if head != sha {
            self.db.enqueue(repo.id, number, &head, false)?;
            return Ok(None);
        }
        self.apply_restored(repo.id, &mut out)?;
        // Suppressions may have changed while the models were working.
        let suppressions = self.suppressions(repo.id)?;
        let open = open_findings(&out.findings, &suppressions);
        let already: HashSet<String> = self
            .db
            .query(
                "SELECT fingerprint FROM posted WHERE repo_id=? AND number=?",
                params![repo.id, number as i64],
            )?
            .iter()
            .filter_map(|r| r["fingerprint"].as_str().map(String::from))
            .collect();
        let link = self.pr_link(repo.id, number);
        let comments = review::comments(&open, &repo.policy, &already, &link);
        let summary = review::render_summary(&out, &open, out.findings.len() - open.len(), &link);
        let (posted, result) = repo.host.post_review(&pr, &summary, &comments).await;
        for print in posted {
            self.db.exec(
                "INSERT OR IGNORE INTO posted VALUES(?,?,?)",
                params![repo.id, number as i64, print],
            )?;
        }
        result?;
        let (passed, text) = review::gate(&open, out.incomplete, &repo.policy);
        let status = if passed {
            Status::Success
        } else {
            Status::Failure
        };
        self.status(repo, sha, status, &text).await;
        let critical = open
            .iter()
            .filter(|f| f.severity == Severity::Critical)
            .count();
        self.notify(repo, &pr, critical).await;
        Ok(Some(out))
    }

    /// Rejected findings a person restored come back.
    fn apply_restored(&self, repo_id: i64, out: &mut Outcome) -> Result<()> {
        let restored: HashSet<String> = self
            .db
            .query(
                "SELECT fingerprint FROM restored WHERE repo_id=?",
                [repo_id],
            )?
            .iter()
            .filter_map(|r| r["fingerprint"].as_str().map(String::from))
            .collect();
        let (back, rejected): (Vec<_>, Vec<_>) = std::mem::take(&mut out.rejected)
            .into_iter()
            .partition(|f| restored.contains(&f.fingerprint));
        out.rejected = rejected;
        out.findings.extend(back.into_iter().map(|mut f| {
            f.verdict = "restored".into();
            f
        }));
        Ok(())
    }

    /// Run one queued job. Returns false when the queue is empty.
    pub async fn work_once(&self) -> Result<bool> {
        let Some(job) = self.db.claim()? else {
            return Ok(false);
        };
        let int = |k: &str| job[k].as_i64().unwrap_or(0);
        let (id, number, attempts) = (int("id"), int("number") as u64, int("attempts"));
        let sha = job["sha"].as_str().unwrap_or("").to_string();
        let started = Instant::now();
        let repo = self.repo(int("repo_id"));
        let result = match &repo {
            Ok(repo) => self.run(repo, number, &sha, int("full") == 1).await,
            Err(e) => Err(anyhow::anyhow!("{e:#}")),
        };
        let elapsed = started.elapsed().as_millis() as i64;
        match result {
            Ok(Some(out)) => {
                self.db.exec(
                    "UPDATE jobs SET status='done', full=0, error=NULL, outcome=?, tokens_in=?, tokens_out=?, duration_ms=?, finished=? WHERE id=?",
                    params![serde_json::to_string(&out)?, out.tokens_in as i64, out.tokens_out as i64, elapsed, now(), id],
                )?;
            }
            Ok(None) => {
                self.db.exec(
                    "UPDATE jobs SET status='superseded', finished=? WHERE id=?",
                    params![now(), id],
                )?;
            }
            Err(e) => {
                let message: String = format!("{e:#}").chars().take(500).collect();
                tracing::warn!("review job {id} attempt {attempts} failed: {message}");
                let retry = attempts < 3;
                self.db.exec(
                    "UPDATE jobs SET status=?, error=?, run_after=?, finished=? WHERE id=?",
                    params![
                        if retry { "queued" } else { "failed" },
                        message,
                        now() + 30 * attempts * attempts,
                        now(),
                        id
                    ],
                )?;
                if let (false, Ok(repo)) = (retry, &repo) {
                    self.status(repo, &sha, Status::Error, "Review failed; see HelfReview")
                        .await;
                }
            }
        }
        Ok(true)
    }

    /// Recompute the merge status after someone suppresses, reopens or restores a finding.
    pub async fn regate(&self, job: &Value) -> Result<()> {
        let repo = self.repo(job["repo_id"].as_i64().context("job")?)?;
        let out: Outcome =
            serde_json::from_str(job["outcome"].as_str().context("review has no result")?)?;
        let open = open_findings(&out.findings, &self.suppressions(repo.id)?);
        let (passed, text) = review::gate(&open, out.incomplete, &repo.policy);
        let status = if passed {
            Status::Success
        } else {
            Status::Failure
        };
        self.status(&repo, job["sha"].as_str().unwrap_or(""), status, &text)
            .await;
        Ok(())
    }
}

pub fn start(app: Arc<App>) {
    for _ in 0..2 {
        let app = app.clone();
        tokio::spawn(async move {
            loop {
                match app.work_once().await {
                    Ok(true) => {}
                    Ok(false) => tokio::time::sleep(Duration::from_secs(1)).await,
                    Err(e) => {
                        tracing::error!("worker: {e:#}");
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                }
            }
        });
    }
    tokio::spawn(async move {
        loop {
            app.sync_all().await;
            let seconds: u64 = app
                .setting("poll_seconds")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(60);
            tokio::time::sleep(Duration::from_secs(seconds.max(30))).await;
        }
    });
}
