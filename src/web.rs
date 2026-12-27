//! HTTP: dashboard and API with roles.
use axum::{
    extract::{DefaultBodyLimit, FromRequestParts, Path, State},
    http::{header, request::Parts, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use rusqlite::params;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::HashMap, sync::Arc, sync::Mutex};

use crate::{
    actions,
    config::Config,
    db::{self, now, Db},
    fix,
    hosts::Kind,
    review::{self, Finding, Outcome, Policy},
    store::{ConnectionInput, ModelInput, Vault, MAX_MODELS},
};

pub struct App {
    pub cfg: Config,
    pub db: Db,
    pub vault: Vault,
    failures: Mutex<HashMap<String, (u32, i64)>>,
    setup: Mutex<()>,
}

impl App {
    pub fn new(cfg: Config, db: Db, vault: Vault) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            db,
            vault,
            failures: Mutex::default(),
            setup: Mutex::default(),
        })
    }
}

type AppState = State<Arc<App>>;

pub struct Error(StatusCode, String);
type ApiResult = Result<Json<Value>, Error>;

impl<E: Into<anyhow::Error>> From<E> for Error {
    fn from(e: E) -> Self {
        let e: anyhow::Error = e.into();
        tracing::warn!("request failed: {e:#}");
        Error(
            StatusCode::BAD_REQUEST,
            format!("{e:#}").chars().take(300).collect(),
        )
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": self.1}))).into_response()
    }
}

fn fail(code: StatusCode, msg: &str) -> Error {
    Error(code, msg.into())
}

pub struct User {
    id: i64,
    name: String,
    role: String,
    token: String,
}

impl FromRequestParts<Arc<App>> for User {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, Error> {
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "));
        let denied = || fail(StatusCode::UNAUTHORIZED, "Please sign in");
        let token = token.ok_or_else(denied)?.to_string();
        let u = app.db.session(&token)?.ok_or_else(denied)?;
        Ok(User {
            id: u["id"].as_i64().unwrap_or(0),
            name: u["username"].as_str().unwrap_or("").into(),
            role: u["role"].as_str().unwrap_or("viewer").into(),
            token,
        })
    }
}

impl User {
    fn member(&self) -> Result<(), Error> {
        if self.role == "viewer" {
            Err(fail(
                StatusCode::FORBIDDEN,
                "Viewers cannot change anything",
            ))
        } else {
            Ok(())
        }
    }
    fn admin(&self) -> Result<(), Error> {
        if self.role != "admin" {
            Err(fail(StatusCode::FORBIDDEN, "Admins only"))
        } else {
            Ok(())
        }
    }
}

#[derive(Deserialize)]
struct Login {
    username: String,
    password: String,
}

/// Whether the first administrator still has to be created.
async fn state(State(app): AppState) -> ApiResult {
    Ok(Json(json!({
        "needs_setup": app.db.query("SELECT 1 FROM users", [])?.is_empty(),
        "version": env!("CARGO_PKG_VERSION"),
    })))
}

/// Works exactly once, on a fresh installation.
async fn setup(State(app): AppState, Json(body): Json<Login>) -> ApiResult {
    let _guard = app.setup.lock().unwrap_or_else(|e| e.into_inner());
    if !app.db.query("SELECT 1 FROM users", [])?.is_empty() {
        return Err(fail(StatusCode::CONFLICT, "HelfReview is already set up"));
    }
    app.db
        .create_user(&body.username, &body.password, "admin")?;
    app.db.audit(&body.username, "set up", "");
    Ok(Json(json!({})))
}

async fn login(State(app): AppState, Json(body): Json<Login>) -> ApiResult {
    let key = body.username.to_lowercase();
    {
        let mut failures = app.failures.lock().unwrap_or_else(|e| e.into_inner());
        failures.retain(|_, (_, at)| now() - *at < 900);
        if failures.get(&key).is_some_and(|(n, _)| *n >= 5) {
            return Err(fail(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many attempts. Try again in 15 minutes.",
            ));
        }
    }
    match app.db.login(&body.username, &body.password)? {
        Some((token, role)) => {
            app.failures
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
            app.db.audit(&body.username, "login", "");
            Ok(Json(json!({"token": token, "role": role})))
        }
        None => {
            let mut failures = app.failures.lock().unwrap_or_else(|e| e.into_inner());
            let entry = failures.entry(key).or_insert((0, now()));
            *entry = (entry.0 + 1, now());
            Err(fail(StatusCode::UNAUTHORIZED, "Wrong username or password"))
        }
    }
}

async fn logout(State(app): AppState, user: User) -> ApiResult {
    app.db.logout(&user.token)?;
    Ok(Json(json!({})))
}

async fn overview(State(app): AppState, user: User) -> ApiResult {
    let mut repos = app.db.query("SELECT * FROM repos ORDER BY host,name", [])?;
    for r in &mut repos {
        r["policy"] = json!(serde_json::from_str::<Policy>(
            r["policy"].as_str().unwrap_or("{}")
        )?);
    }
    let mut prs = app.db.query(
        "SELECT p.*, j.id AS job_id, j.status AS review_status, j.outcome, j.error, j.finished FROM prs p LEFT JOIN jobs j \
         ON j.repo_id=p.repo_id AND j.number=p.number AND j.sha=p.sha ORDER BY p.updated_at DESC",
        [],
    )?;
    let events = app.db.query(
        "SELECT repo_id,number,fingerprint,action,reason,note,actor,at FROM events ORDER BY id",
        [],
    )?;
    let fixes = app.db.query(
        "SELECT id,repo_id,number,fingerprint,base_sha,diff,explanation,author,votes,approved,pr_url FROM fixes ORDER BY id",
        [],
    )?;
    let mut suppressions = HashMap::new();
    for r in &repos {
        let id = r["id"].as_i64().unwrap_or(0);
        suppressions.insert(id, app.suppressions(id)?);
    }
    for p in &mut prs {
        let mut out: Value = p["outcome"]
            .as_str()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or(Value::Null);
        let active = p["repo_id"].as_i64().and_then(|id| suppressions.get(&id));
        for list in ["findings", "rejected"] {
            let Some(findings) = out.get_mut(list).and_then(Value::as_array_mut) else {
                continue;
            };
            for f in findings {
                let id = f["fingerprint"].clone();
                let mine = |d: &&Value| {
                    d["repo_id"] == p["repo_id"]
                        && d["number"] == p["number"]
                        && d["fingerprint"] == id
                };
                let finding: Finding = serde_json::from_value(f.clone())?;
                if let Some(s) = active.and_then(|list| review::suppressed(&finding, list)) {
                    f["suppression"] = json!(s);
                }
                f["events"] = json!(events.iter().filter(mine).collect::<Vec<_>>());
                if let Some(mut latest) = fixes.iter().rev().find(mine).cloned() {
                    latest["votes"] =
                        serde_json::from_str(latest["votes"].as_str().unwrap_or("[]"))?;
                    latest["stale"] = json!(latest["base_sha"] != p["sha"]);
                    f["fix"] = latest;
                }
            }
        }
        p["outcome"] = out;
    }
    let commits = app
        .db
        .query("SELECT * FROM commits ORDER BY date DESC LIMIT 1000", [])?;
    let listed = app.db.query(
        "SELECT id,repo_id,path,scope,reason,note,title,snippet,actor,at,expires FROM suppressions ORDER BY id DESC",
        [],
    )?;
    let totals = app.db.one(
        "SELECT COUNT(*) AS reviews, COALESCE(AVG(duration_ms),0) AS avg_ms, COALESCE(SUM(tokens_in),0) AS tokens_in, \
         COALESCE(SUM(tokens_out),0) AS tokens_out FROM jobs WHERE status='done'",
        [],
    )?;
    let models = app.db.query("SELECT name FROM models ORDER BY id", [])?;
    let mut connected = Vec::new();
    for kind in [Kind::Github, Kind::Gitlab, Kind::Bitbucket] {
        if !app
            .setting(&format!("connection:{}", kind.as_str()))?
            .is_empty()
        {
            connected.push(kind.as_str());
        }
    }
    Ok(Json(
        json!({"me": {"username": user.name, "role": user.role}, "repos": repos, "prs": prs, "commits": commits,
        "suppressions": listed, "totals": totals, "models": models, "connected": connected}),
    ))
}

async fn sync(State(app): AppState, user: User) -> ApiResult {
    user.member()?;
    Ok(Json(json!({"errors": app.sync_all().await})))
}

#[derive(Deserialize)]
struct ReviewRequest {
    repo_id: i64,
    number: u64,
}

async fn review_now(State(app): AppState, user: User, Json(r): Json<ReviewRequest>) -> ApiResult {
    user.member()?;
    let status = app.request_review(r.repo_id, r.number).await?;
    app.db.audit(
        &user.name,
        "review",
        &format!("repo {} #{}", r.repo_id, r.number),
    );
    Ok(Json(json!({"status": status})))
}

#[derive(Deserialize)]
struct FindingAction {
    job_id: i64,
    fingerprint: String,
    /// comment, suppress, reopen or restore
    action: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    days: i64,
}

/// The reviewed job, and the finding with this fingerprint in the list named by `rejected`.
fn job_finding(
    app: &App,
    job_id: i64,
    fingerprint: &str,
    rejected: bool,
) -> Result<(Value, Finding), Error> {
    let job = app
        .db
        .one("SELECT * FROM jobs WHERE id=? AND status='done'", [job_id])?
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, "No such review"))?;
    let out: Outcome = serde_json::from_str(job["outcome"].as_str().unwrap_or("{}"))?;
    let list = if rejected {
        &out.rejected
    } else {
        &out.findings
    };
    let finding = list
        .iter()
        .find(|f| f.fingerprint == fingerprint)
        .cloned()
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, "No such finding"))?;
    Ok((job, finding))
}

/// Every decision made in the dashboard is also written on the pull request.
async fn finding_action(
    State(app): AppState,
    user: User,
    Json(a): Json<FindingAction>,
) -> ApiResult {
    user.member()?;
    let (job, finding) = job_finding(&app, a.job_id, &a.fingerprint, a.action == "restore")?;
    let decision = actions::Decision {
        action: &a.action,
        reason: &a.reason,
        note: &a.note,
        scope: &a.scope,
        days: a.days,
    };
    actions::apply(&app, &job, &finding, decision, &user.name).await?;
    Ok(Json(json!({})))
}

/// Removes a suppression from the list. The code is reviewed normally from then on.
async fn unsuppress(State(app): AppState, user: User, Path(id): Path<i64>) -> ApiResult {
    user.member()?;
    let repo_id = app
        .db
        .one("SELECT repo_id FROM suppressions WHERE id=?", [id])?
        .and_then(|r| r["repo_id"].as_i64())
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, "No such suppression"))?;
    app.db.exec("DELETE FROM suppressions WHERE id=?", [id])?;
    app.db
        .audit(&user.name, "remove suppression", &id.to_string());
    // Open pull requests may be blocked again.
    for job in app.db.query(
        "SELECT j.* FROM jobs j JOIN prs p ON p.repo_id=j.repo_id AND p.number=j.number AND p.sha=j.sha \
         WHERE j.repo_id=? AND j.status='done' AND p.state='open'",
        [repo_id],
    )? {
        app.regate(&job).await?;
    }
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
struct FixRequest {
    job_id: i64,
    fingerprint: String,
}

/// One team writes a patch, the other reviews it. Nothing is changed in Git yet.
async fn propose_fix(State(app): AppState, user: User, Json(r): Json<FixRequest>) -> ApiResult {
    user.member()?;
    // In its own task: it finishes and is stored even if the browser stops waiting.
    tokio::spawn(write_fix(app, user, r))
        .await
        .map_err(|e| anyhow::anyhow!(e))?
}

async fn write_fix(app: Arc<App>, user: User, r: FixRequest) -> ApiResult {
    let (job, finding) = job_finding(&app, r.job_id, &r.fingerprint, false)?;
    let repo_id = job["repo_id"].as_i64().unwrap_or(0);
    let number = job["number"].as_u64().unwrap_or(0);
    let sha = job["sha"].as_str().unwrap_or("").to_string();
    let repo = app.repo(repo_id)?;
    let pr = repo.host.get_pr(number).await?;
    if pr.state != "open" || pr.sha != sha {
        return Err(fail(
            StatusCode::CONFLICT,
            "The pull request has changed. Wait for the new review.",
        ));
    }
    let (original, blob) = repo.host.contents(&finding.path, &sha).await?;
    let p = fix::propose(&app.models()?, &finding, &original).await?;
    app.db.exec(
        "INSERT INTO fixes(repo_id,number,fingerprint,base_sha,path,blob,edits,diff,explanation,author,votes,approved,actor,at) \
         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        params![
            repo_id,
            number as i64,
            finding.fingerprint,
            sha,
            finding.path,
            blob,
            serde_json::to_string(&p.edits)?,
            p.diff,
            p.explanation,
            p.author,
            serde_json::to_string(&p.votes)?,
            p.approved,
            user.name,
            now()
        ],
    )?;
    app.db.audit(
        &user.name,
        "propose fix",
        &format!("repo {repo_id} #{number} {}", finding.fingerprint),
    );
    Ok(Json(json!({"approved": p.approved})))
}

#[derive(Deserialize)]
struct CreateFix {
    fix_id: i64,
}

/// Opens a pull request with an approved fix against the branch of the reviewed pull request.
async fn create_fix(State(app): AppState, user: User, Json(r): Json<CreateFix>) -> ApiResult {
    user.member()?;
    let row = app
        .db
        .one("SELECT * FROM fixes WHERE id=?", [r.fix_id])?
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, "No such fix"))?;
    if row["approved"].as_i64() != Some(1) {
        return Err(fail(
            StatusCode::CONFLICT,
            "The reviewing models did not approve this fix",
        ));
    }
    // Claim it, so two clicks cannot open two pull requests.
    if app.db.exec(
        "UPDATE fixes SET pr_url='' WHERE id=? AND pr_url IS NULL",
        [r.fix_id],
    )? == 0
    {
        return Err(fail(
            StatusCode::CONFLICT,
            "A pull request for this fix already exists or is being created",
        ));
    }
    // In its own task, so a browser that stops waiting cannot leave the fix half created.
    let task = tokio::spawn(async move {
        let result = open_fix_pr(&app, &row, &user.name).await;
        if result.is_err() {
            app.db
                .exec("UPDATE fixes SET pr_url=NULL WHERE id=?", [r.fix_id])?;
        }
        result
    });
    let url = task.await.map_err(|e| anyhow::anyhow!(e))??;
    Ok(Json(json!({"url": url})))
}

async fn open_fix_pr(app: &App, row: &Value, actor: &str) -> anyhow::Result<String> {
    let text = |k: &str| row[k].as_str().unwrap_or("").to_string();
    let (id, repo_id) = (
        row["id"].as_i64().unwrap_or(0),
        row["repo_id"].as_i64().unwrap_or(0),
    );
    let number = row["number"].as_u64().unwrap_or(0);
    let (path, fingerprint) = (text("path"), text("fingerprint"));
    let repo = app.repo(repo_id)?;
    let pr = repo.host.get_pr(number).await?;
    anyhow::ensure!(
        pr.state == "open" && pr.sha == text("base_sha"),
        "The pull request has changed since this fix was written. Suggest a new fix."
    );
    anyhow::ensure!(
        pr.head_repo.eq_ignore_ascii_case(&repo.name),
        "The pull request comes from a fork, so a fix branch cannot be created here"
    );
    let (original, blob) = repo.host.contents(&path, &pr.sha).await?;
    anyhow::ensure!(
        blob == text("blob"),
        "The file has changed. Suggest a new fix."
    );
    let edits: Vec<fix::Edit> = serde_json::from_str(&text("edits"))?;
    let fixed = fix::apply(&original, &edits)?;
    let short = actions::short_id(&fingerprint);
    let branch = format!("helfreview/fix-{short}-{id}");
    let title = format!("Fix security finding {short} from #{number}");
    repo.host
        .commit_to_new_branch(&path, &blob, &fixed, &pr.sha, &branch, &title)
        .await?;
    let approvals: Vec<fix::FixVote> = serde_json::from_str(&text("votes"))?;
    let reviewers: Vec<&str> = approvals
        .iter()
        .filter(|v| v.approve)
        .map(|v| v.model.as_str())
        .collect();
    let body = format!(
        "Automatic fix for finding `{short}` of #{number} in `{}`.\n\n{}\n\nWritten by `{}`, approved by `{}`, requested by `{}`.\n\n\
         **Read and test the change before merging.**",
        path.replace('`', ""),
        text("explanation"),
        text("author"),
        reviewers.join("`, `"),
        actor.replace('`', ""),
    );
    let url = repo
        .host
        .create_pr(&branch, &pr.branch, &title, &body)
        .await?;
    app.db
        .exec("UPDATE fixes SET pr_url=? WHERE id=?", params![url, id])?;
    app.db.audit(actor, "create fix PR", &url);
    let note = format!("**HelfReview:** a fix for finding `{short}` is ready for review: {url}");
    if let Err(e) = repo.host.comment(number, &note).await {
        tracing::warn!("could not announce the fix: {e:#}");
    }
    Ok(url)
}

/// Connected models without their keys.
async fn models(State(app): AppState, user: User) -> ApiResult {
    user.admin()?;
    let rows = app.db.query(
        "SELECT id,name,provider,base_url,model, api_key<>'' AS has_key FROM models ORDER BY id",
        [],
    )?;
    Ok(Json(json!({"models": rows, "max": MAX_MODELS})))
}

async fn save_model(State(app): AppState, user: User, Json(m): Json<ModelInput>) -> ApiResult {
    user.admin()?;
    let detail = format!("{} ({})", m.name, m.model);
    app.save_model(m)?;
    app.db.audit(&user.name, "save model", &detail);
    Ok(Json(json!({})))
}

async fn delete_model(State(app): AppState, user: User, Path(id): Path<i64>) -> ApiResult {
    user.admin()?;
    app.db.exec("DELETE FROM models WHERE id=?", [id])?;
    app.db.audit(&user.name, "delete model", &id.to_string());
    Ok(Json(json!({})))
}

/// One tiny request to check the key and the model ID.
async fn test_model(State(app): AppState, user: User, Path(id): Path<i64>) -> ApiResult {
    user.admin()?;
    let name = app
        .db
        .one("SELECT name FROM models WHERE id=?", [id])?
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, "No such model"))?;
    let llm = app
        .models()?
        .into_iter()
        .find(|m| name["name"] == m.name.as_str())
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, "No such model"))?;
    llm.chat("You are a connectivity test.", "Reply with the word OK.")
        .await?;
    Ok(Json(json!({"ok": true})))
}

/// Git platforms. Tokens are never sent back to the browser.
async fn connections(State(app): AppState, user: User) -> ApiResult {
    user.admin()?;
    let mut out = serde_json::Map::new();
    for kind in [Kind::Github, Kind::Gitlab, Kind::Bitbucket] {
        let value = match app.connection(kind)? {
            Some(c) => json!({"connected": true, "url": c.url, "email": c.email}),
            None => json!({"connected": false, "url": "", "email": ""}),
        };
        out.insert(kind.as_str().into(), value);
    }
    Ok(Json(Value::Object(out)))
}

async fn save_connection(
    State(app): AppState,
    user: User,
    Path(host): Path<String>,
    Json(input): Json<ConnectionInput>,
) -> ApiResult {
    user.admin()?;
    let kind = Kind::parse(&host)?;
    app.save_connection(kind, input)?;
    app.db.audit(&user.name, "save connection", kind.as_str());
    Ok(Json(json!({})))
}

async fn delete_connection(
    State(app): AppState,
    user: User,
    Path(host): Path<String>,
) -> ApiResult {
    user.admin()?;
    let kind = Kind::parse(&host)?;
    app.db.exec(
        "DELETE FROM settings WHERE key=?",
        [format!("connection:{}", kind.as_str())],
    )?;
    app.db.audit(&user.name, "delete connection", kind.as_str());
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
struct RepoBody {
    host: String,
    name: String,
    #[serde(default)]
    policy: Policy,
}

async fn save_repo(State(app): AppState, user: User, Json(r): Json<RepoBody>) -> ApiResult {
    user.admin()?;
    let name = r.name.trim().trim_matches('/');
    let host = app.host(Kind::parse(&r.host)?, name)?;
    r.policy.globs()?;
    // Fail now, with the host's own message, if the token cannot see the repository.
    host.list_prs(1).await?;
    let policy = serde_json::to_string(&r.policy)?;
    app.db.exec("INSERT INTO repos(host,name,policy) VALUES(?,?,?) ON CONFLICT(host,name) DO UPDATE SET policy=excluded.policy",
        params![r.host, name, policy])?;
    app.db.audit(
        &user.name,
        "save repository",
        &format!("{}:{name} {policy}", r.host),
    );
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
struct Settings {
    public_url: String,
    notify_url: String,
    poll_seconds: u64,
}

async fn settings(State(app): AppState, user: User) -> ApiResult {
    user.admin()?;
    Ok(Json(json!({
        "public_url": app.link(),
        "notify_set": !app.setting("notify_url")?.is_empty(),
        "poll_seconds": app.setting("poll_seconds")?.parse::<u64>().unwrap_or(60),
    })))
}

async fn save_settings(State(app): AppState, user: User, Json(s): Json<Settings>) -> ApiResult {
    user.admin()?;
    for url in [&s.public_url, &s.notify_url] {
        if !url.is_empty() && !url.starts_with("http://") && !url.starts_with("https://") {
            return Err(fail(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Addresses must start with https:// or http://",
            ));
        }
    }
    app.set_setting("public_url", s.public_url.trim().trim_end_matches('/'))?;
    // The webhook address contains a secret: empty keeps it, "-" removes it.
    match s.notify_url.trim() {
        "" => {}
        "-" => app.set_setting("notify_url", "")?,
        url => app.set_setting("notify_url", url)?,
    }
    app.set_setting("poll_seconds", &s.poll_seconds.clamp(30, 3600).to_string())?;
    app.db.audit(&user.name, "save settings", "");
    Ok(Json(json!({})))
}

async fn delete_repo(State(app): AppState, user: User, Path(id): Path<i64>) -> ApiResult {
    user.admin()?;
    app.db.exec("DELETE FROM repos WHERE id=?", [id])?;
    app.db
        .audit(&user.name, "delete repository", &id.to_string());
    Ok(Json(json!({})))
}

async fn users(State(app): AppState, user: User) -> ApiResult {
    user.admin()?;
    Ok(Json(json!(app.db.query(
        "SELECT id,username,role FROM users ORDER BY username",
        []
    )?)))
}

#[derive(Deserialize)]
struct NewUser {
    username: String,
    password: String,
    role: String,
}

async fn add_user(State(app): AppState, user: User, Json(n): Json<NewUser>) -> ApiResult {
    user.admin()?;
    app.db.create_user(&n.username, &n.password, &n.role)?;
    app.db.audit(
        &user.name,
        "create user",
        &format!("{} ({})", n.username, n.role),
    );
    Ok(Json(json!({})))
}

async fn delete_user(State(app): AppState, user: User, Path(id): Path<i64>) -> ApiResult {
    user.admin()?;
    if id == user.id {
        return Err(fail(StatusCode::BAD_REQUEST, "You cannot delete yourself"));
    }
    app.db.exec("DELETE FROM users WHERE id=?", [id])?;
    app.db.audit(&user.name, "delete user", &id.to_string());
    Ok(Json(json!({})))
}

async fn audit(State(app): AppState, user: User) -> ApiResult {
    user.admin()?;
    Ok(Json(json!(app.db.query(
        "SELECT at,actor,action,detail FROM audit ORDER BY id DESC LIMIT 200",
        []
    )?)))
}

pub fn router(app: Arc<App>) -> Router {
    let csp = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
    Router::new()
        .route(
            "/",
            get(move || async move {
                (
                    [
                        (header::CONTENT_SECURITY_POLICY, csp),
                        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                    ],
                    Html(include_str!("../static/index.html")),
                )
            }),
        )
        .route(
            "/healthz",
            get(|State(app): AppState| async move {
                match app.db.query("SELECT 1", []) {
                    Ok(_) => (StatusCode::OK, "ok"),
                    Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "database unavailable"),
                }
            }),
        )
        .route("/api/state", get(state))
        .route("/api/setup", post(setup))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/overview", get(overview))
        .route("/api/sync", post(sync))
        .route("/api/review", post(review_now))
        .route("/api/findings/action", post(finding_action))
        .route("/api/suppressions/{id}", delete(unsuppress))
        .route("/api/fix/propose", post(propose_fix))
        .route("/api/fix/create", post(create_fix))
        .route("/api/models", get(models).post(save_model))
        .route("/api/models/{id}", delete(delete_model))
        .route("/api/models/{id}/test", post(test_model))
        .route("/api/connections", get(connections))
        .route(
            "/api/connections/{host}",
            post(save_connection).delete(delete_connection),
        )
        .route("/api/repos", post(save_repo))
        .route("/api/repos/{id}", delete(delete_repo))
        .route("/api/settings", get(settings).post(save_settings))
        .route("/api/users", get(users).post(add_user))
        .route("/api/users/{id}", delete(delete_user))
        .route("/api/audit", get(audit))
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .with_state(app)
}

/// Creates the first admin from ADMIN_PASSWORD when given; otherwise the dashboard asks for one.
pub fn bootstrap(cfg: &Config, db: &db::Db) -> anyhow::Result<()> {
    // A restart while a fix pull request was being opened must not leave it locked.
    db.exec("UPDATE fixes SET pr_url=NULL WHERE pr_url=''", [])?;
    let password = cfg.get("ADMIN_PASSWORD");
    if !password.is_empty() && db.query("SELECT 1 FROM users", [])?.is_empty() {
        db.create_user(cfg.or("ADMIN_USERNAME", "admin"), password, "admin")?;
    }
    Ok(())
}
