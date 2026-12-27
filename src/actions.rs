//! Decisions on findings, shared by the dashboard and by commands written on pull requests.
use anyhow::{bail, Context, Result};
use rusqlite::params;
use serde_json::{json, Value};

use crate::db::now;
use crate::review::{self, Finding, Outcome};
use crate::web::App;

/// The short form of a fingerprint, as shown in comments and the dashboard.
pub fn short_id(fingerprint: &str) -> &str {
    fingerprint.get(..8).unwrap_or(fingerprint)
}

#[derive(Default)]
pub struct Decision<'a> {
    /// comment, suppress, reopen or restore
    pub action: &'a str,
    /// false_positive or accepted_risk
    pub reason: &'a str,
    pub note: &'a str,
    /// code or file
    pub scope: &'a str,
    /// 0 keeps a suppression forever.
    pub days: i64,
}

/// The pull request is told first: if that fails, nothing changes.
pub async fn apply(
    app: &App,
    job: &Value,
    finding: &Finding,
    d: Decision<'_>,
    actor: &str,
) -> Result<()> {
    let repo_id = job["repo_id"].as_i64().context("job")?;
    let number = job["number"].as_i64().context("job")?;
    let note = review::sanitize(&d.note.trim().chars().take(2000).collect::<String>());
    let scope = if d.scope == "file" { "file" } else { "code" };
    let days = d.days.clamp(0, 3650);
    let headline = match d.action {
        "comment" if note.is_empty() => bail!("Write a comment"),
        "comment" => "New comment on a finding".to_string(),
        "suppress" => {
            let reason = match d.reason {
                "false_positive" => "false positive",
                "accepted_risk" => "accepted risk",
                _ => bail!("Choose why the finding is suppressed"),
            };
            if note.is_empty() {
                bail!("Explain why the finding is suppressed");
            }
            let what = if scope == "file" {
                "this kind of finding in this file"
            } else {
                "this code"
            };
            let long = if days == 0 {
                String::new()
            } else {
                format!(" for {days} days")
            };
            format!("Finding suppressed as {reason}: {what}{long}")
        }
        "reopen" => "Suppression removed".to_string(),
        "restore" => "Rejected finding restored as a real issue".to_string(),
        _ => bail!("Unknown action"),
    };
    let quoted = note
        .lines()
        .map(|l| format!("> {l}"))
        .collect::<Vec<_>>()
        .join("\n");
    let text = format!(
        "**HelfReview: {headline}** by `{}`\n\n**{}** ({}, ID `{}`) at `{}:{}`\nOWASP: [{}]({})\n\n{quoted}\n\n[Open in dashboard]({})",
        actor.replace('`', ""),
        finding.title,
        finding.severity.as_str(),
        short_id(&finding.fingerprint),
        finding.path.replace('`', ""),
        finding.line,
        finding.owasp,
        finding.reference,
        app.pr_link(repo_id, number as u64),
    );
    app.repo(repo_id)?
        .host
        .comment(number as u64, &text)
        .await?;
    let fingerprint = &finding.fingerprint;
    let mut job = job.clone();
    match d.action {
        "suppress" => {
            app.db.exec(
                "INSERT INTO suppressions(repo_id,path,scope,code_hash,category,fingerprint,reason,note,title,snippet,actor,at,expires) \
                 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                params![
                    repo_id,
                    finding.path,
                    scope,
                    finding.code_hash,
                    finding.owasp.get(..3).unwrap_or(""),
                    fingerprint,
                    d.reason,
                    note,
                    finding.title,
                    finding.snippet,
                    actor,
                    now(),
                    (days > 0).then(|| now() + days * 86400)
                ],
            )?;
        }
        "reopen" => {
            for s in app
                .suppressions(repo_id)?
                .iter()
                .filter(|s| s.covers(finding))
            {
                app.db.exec("DELETE FROM suppressions WHERE id=?", [s.id])?;
            }
        }
        "restore" => {
            app.db.exec(
                "INSERT OR IGNORE INTO restored VALUES(?,?)",
                params![repo_id, fingerprint],
            )?;
            let mut out: Outcome = serde_json::from_str(job["outcome"].as_str().unwrap_or("{}"))?;
            out.rejected.retain(|f| &f.fingerprint != fingerprint);
            out.findings.push(Finding {
                verdict: "restored".into(),
                ..finding.clone()
            });
            let stored = serde_json::to_string(&out)?;
            app.db.exec(
                "UPDATE jobs SET outcome=? WHERE id=?",
                params![stored, job["id"].as_i64()],
            )?;
            job["outcome"] = json!(stored);
        }
        _ => {}
    }
    app.db.exec(
        "INSERT INTO events(repo_id,number,fingerprint,action,reason,note,actor,at) VALUES(?,?,?,?,?,?,?,?)",
        params![repo_id, number, fingerprint, d.action, d.reason, note, actor, now()],
    )?;
    app.db.audit(
        actor,
        &format!("{} finding", d.action),
        &format!("repo {repo_id} #{number} {fingerprint}"),
    );
    if d.action != "comment" {
        app.regate(&job).await?;
    }
    Ok(())
}

/// `/fp ID reason`, `/suppress ID [30d] reason` or `/reopen ID`
pub struct Command<'a> {
    pub action: &'static str,
    pub reason: &'static str,
    pub id: &'a str,
    pub days: i64,
    pub note: String,
}

/// None when the comment is not meant for us; Err with a usage hint when it is malformed.
pub fn parse_command(body: &str) -> Option<Result<Command<'_>, &'static str>> {
    const USAGE: &str =
        "Usage: `/fp ID reason`, `/suppress ID [30d] reason` or `/reopen ID`. The ID is shown next to each finding.";
    let split = |t| str::split_once(t, char::is_whitespace).unwrap_or((t, ""));
    let (word, rest) = split(body.trim());
    let (action, reason) = match word {
        "/fp" => ("suppress", "false_positive"),
        "/suppress" => ("suppress", "accepted_risk"),
        "/reopen" => ("reopen", ""),
        _ => return None,
    };
    let (id, mut note) = split(rest.trim());
    let id = id.trim_matches('`');
    note = note.trim();
    let mut days = 0;
    if word == "/suppress" {
        let (first, after) = split(note);
        if let Some(n) = first.strip_suffix('d').and_then(|n| n.parse().ok()) {
            (days, note) = (n, after.trim());
        }
    }
    if id.len() < 6
        || !id.chars().all(|c| c.is_ascii_hexdigit())
        || (action == "suppress" && note.is_empty())
    {
        return Some(Err(USAGE));
    }
    Some(Ok(Command {
        action,
        reason,
        id,
        days,
        note: note.to_string(),
    }))
}

/// Who wrote a command: `id` for permission checks, `name` for people.
pub struct Writer<'a> {
    pub id: &'a str,
    pub name: &'a str,
}

/// Runs a command someone wrote on a pull request, and answers there.
pub async fn run_command(
    app: &App,
    repo_id: i64,
    number: u64,
    author_id: &str,
    user: Writer<'_>,
    body: &str,
) {
    let Some(command) = parse_command(body) else {
        return;
    };
    let name = user.name.replace(['`', '@'], "");
    if let Err(e) = execute(app, repo_id, number, author_id, user, command).await {
        tracing::warn!("command from {name} failed: {e:#}");
        let message = format!("**HelfReview:** `{name}` your command was not applied. {e}");
        if let Ok(repo) = app.repo(repo_id) {
            if let Err(e) = repo.host.comment(number, &message).await {
                tracing::warn!("could not answer on the pull request: {e:#}");
            }
        }
    }
}

async fn execute(
    app: &App,
    repo_id: i64,
    number: u64,
    author_id: &str,
    user: Writer<'_>,
    command: Result<Command<'_>, &'static str>,
) -> Result<()> {
    let command = command.map_err(|usage| anyhow::anyhow!(usage))?;
    let repo = app.repo(repo_id)?;
    if !repo.host.can_write(user.id).await? {
        bail!("Only people with write access to the repository can do this.");
    }
    if command.action == "suppress"
        && !repo.policy.author_can_close
        && user.id.eq_ignore_ascii_case(author_id)
    {
        bail!("This repository does not let the author of a pull request suppress its findings.");
    }
    let job = app
        .db
        .one(
            "SELECT * FROM jobs WHERE repo_id=? AND number=? AND status='done' ORDER BY finished DESC, id DESC LIMIT 1",
            params![repo_id, number as i64],
        )?
        .context("This pull request has not been reviewed yet.")?;
    let out: Outcome = serde_json::from_str(job["outcome"].as_str().unwrap_or("{}"))?;
    let id = command.id.to_ascii_lowercase();
    let mut matches = out
        .findings
        .iter()
        .filter(|f| f.fingerprint.starts_with(&id));
    let (Some(finding), None) = (matches.next(), matches.next()) else {
        bail!("No single finding has the ID `{id}`.");
    };
    let decision = Decision {
        action: command.action,
        reason: command.reason,
        note: &command.note,
        scope: "code",
        days: command.days,
    };
    apply(app, &job, finding, decision, user.name).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_well_formed_commands_run() {
        assert!(parse_command("looks fine /fp abcdef12 x").is_none());
        assert!(parse_command("/fpx abcdef12").is_none());
        let c = parse_command("/fp `abcdef12` test code").unwrap().unwrap();
        assert_eq!((c.reason, c.id, c.days), ("false_positive", "abcdef12", 0));
        let c = parse_command("/suppress abcdef12 30d ticket 7")
            .unwrap()
            .unwrap();
        assert_eq!(
            (c.reason, c.days, c.note.as_str()),
            ("accepted_risk", 30, "ticket 7")
        );
        assert!(parse_command("/suppress abcdef12 30d").unwrap().is_err());
        assert!(parse_command("/fp abcdef12").unwrap().is_err());
        assert!(parse_command("/reopen abcdef12").unwrap().is_ok());
    }
}
