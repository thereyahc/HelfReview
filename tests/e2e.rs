//! The real server against fake GitHub, GitLab, Bitbucket and model providers, over HTTP.
use axum::{
    body::Bytes,
    extract::State,
    http::{Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    Router,
};
use helfreview::{config::Config, db::Db, store::Vault, web};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Fake {
    sha: Mutex<String>,
    /// app.py as it is at `sha`.
    app: Mutex<String>,
    /// (method, path, body)
    writes: Mutex<Vec<(String, String, String)>>,
    /// (provider path, system, user)
    prompts: Mutex<Vec<(String, String, String)>>,
    comments: Mutex<Vec<Value>>,
}

const VULNERABLE: &str = "run(\"select \" + x)";
const HELPERS: &str = "def lookup(value):\n    return value\n";

fn start_file() -> String {
    format!("x = input()\n{VULNERABLE}\ny = lookup(x)\n")
}

fn archive(app: &str) -> Vec<u8> {
    let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        Default::default(),
    ));
    for (name, text) in [("repo/app.py", app), ("repo/helpers.py", HELPERS)] {
        let mut header = tar::Header::new_gnu();
        header.set_size(text.len() as u64);
        header.set_mode(0o644);
        tar.append_data(&mut header, name, text.as_bytes()).unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap()
}

fn patch(app: &str) -> String {
    let n = app.lines().count();
    let added: String = app.lines().map(|l| format!("+{l}\n")).collect();
    format!("@@ -0,0 +1,{n} @@\n{added}")
}

fn model_answer(system: &str, user: &str, app: &str) -> String {
    if system.starts_with("You are verifying") {
        let list = user
            .split("Candidates:\n")
            .nth(1)
            .unwrap()
            .split("\n\nCode:")
            .next()
            .unwrap();
        let votes: Vec<Value> = serde_json::from_str::<Vec<Value>>(list)
            .unwrap()
            .iter()
            .map(|c| json!({"id": c["id"], "real": c["title"] != "noise", "reason": "checked"}))
            .collect();
        return json!({ "votes": votes }).to_string();
    }
    if system.starts_with("You fix one") {
        let line = app.lines().position(|l| l == VULNERABLE).unwrap() + 1;
        return json!({"edits": [{"start_line": line, "old": VULNERABLE, "new": "run(\"select ?\", (x,))"}], "explanation": "parameterized"}).to_string();
    }
    if system.starts_with("You review a proposed") {
        return json!({"verdict": [{"approve": true, "reason": "ok"}]}).to_string();
    }
    let line = app.lines().position(|l| l == VULNERABLE).map(|i| i + 1);
    let mut findings = vec![
        json!({"path": "app.py", "line": 1, "severity": "warning", "owasp": "A01", "title": "noise", "description": "d", "remediation": "r"}),
    ];
    if let Some(line) = line {
        findings.push(json!({"path": "app.py", "line": line, "severity": "critical", "owasp": "A05", "cwe": "CWE-89",
            "title": "SQL injection", "description": "d", "remediation": "Use parameters"}));
    }
    json!({"summary": "s", "findings": findings}).to_string()
}

async fn fake(State(f): State<Arc<Fake>>, method: Method, uri: Uri, body: Bytes) -> Response {
    let path = uri.path().to_string();
    let sha = f.sha.lock().unwrap().clone();
    let app = f.app.lock().unwrap().clone();
    let raw = String::from_utf8_lossy(&body).to_string();

    // Model providers, each in its own dialect.
    if path.contains("chat/completions")
        || path == "/v1/messages"
        || path.ends_with(":generateContent")
    {
        let d: Value = serde_json::from_str(&raw).unwrap();
        let text = |v: &Value| v.as_str().unwrap().to_string();
        let (system, user) = if path == "/v1/messages" {
            (text(&d["system"]), text(&d["messages"][0]["content"]))
        } else if path.ends_with(":generateContent") {
            (
                text(&d["systemInstruction"]["parts"][0]["text"]),
                text(&d["contents"][0]["parts"][0]["text"]),
            )
        } else {
            (
                text(&d["messages"][0]["content"]),
                text(&d["messages"][1]["content"]),
            )
        };
        let answer = model_answer(&system, &user, &app);
        f.prompts.lock().unwrap().push((path.clone(), system, user));
        let reply = if path == "/v1/messages" {
            json!({"content": [{"type": "text", "text": answer}], "stop_reason": "end_turn", "usage": {"input_tokens": 5, "output_tokens": 1}})
        } else if path.ends_with(":generateContent") {
            json!({"candidates": [{"content": {"parts": [{"text": answer}]}, "finishReason": "STOP"}]})
        } else {
            json!({"choices": [{"message": {"content": answer}, "finish_reason": "stop"}]})
        };
        return reply.to_string().into_response();
    }

    if method != Method::GET {
        f.writes
            .lock()
            .unwrap()
            .push((method.to_string(), path.clone(), raw));
        return json!({"html_url": "http://x/pr/2", "web_url": "http://x/pr/2", "links": {"html": {"href": "http://x/pr/2"}}})
            .to_string()
            .into_response();
    }

    let now = "2099-01-01T00:00:00Z";
    let github = json!({"number": 1, "title": "t", "state": "open", "html_url": "http://x", "updated_at": now,
        "head": {"ref": "feature", "sha": sha, "repo": {"full_name": "a/b"}}, "user": {"login": "author"}});
    let gitlab = json!({"iid": 1, "title": "t", "state": "opened", "web_url": "http://x", "updated_at": now,
        "source_branch": "feature", "sha": sha, "author": {"username": "author"}, "source_project_id": 1, "target_project_id": 1,
        "diff_refs": {"base_sha": "0", "start_sha": "0", "head_sha": sha}});
    let bitbucket = json!({"id": 1, "title": "t", "state": "OPEN", "updated_on": now, "links": {"html": {"href": "http://x"}},
        "source": {"branch": {"name": "feature"}, "commit": {"hash": sha}, "repository": {"full_name": "a/b"}},
        "author": {"display_name": "Author", "account_id": "1:author"}});
    let page = |v: Value| json!({"values": v}).to_string().into_response();
    let text = |v: Value| v.to_string().into_response();
    let file = || {
        use base64::Engine;
        json!({"content": base64::engine::general_purpose::STANDARD.encode(&app), "sha": "blob", "blob_id": "blob"})
    };
    let comments = f.comments.lock().unwrap().clone();

    if let Some(p) = path.strip_prefix("/api/v3/repos/a/b/") {
        match p {
            "pulls" => text(json!([github])),
            "pulls/1" => text(github),
            "pulls/1/files" => text(
                json!([{"filename": "app.py", "status": "added", "additions": 3, "patch": patch(&app)}]),
            ),
            "commits" | "pulls/comments" => text(json!([])),
            "issues/comments" => text(json!(comments)),
            "contents/app.py" => text(file()),
            p if p.starts_with("tarball/") => archive(&app).into_response(),
            p if p.ends_with("/permission") => {
                text(json!({"permission": if p.contains("/dev/") { "write" } else { "read" }}))
            }
            _ => StatusCode::NOT_FOUND.into_response(),
        }
    } else if path == "/api/v4/users" {
        text(json!([{"id": 7}]))
    } else if let Some(p) = path.strip_prefix("/api/v4/projects/a%2Fb/") {
        match p {
            "merge_requests" => text(json!([gitlab])),
            "merge_requests/1" => text(gitlab),
            "merge_requests/1/diffs" => {
                text(json!([{"new_path": "app.py", "old_path": "app.py", "diff": patch(&app)}]))
            }
            "merge_requests/1/notes" => text(json!(comments)),
            "repository/commits" => text(json!([])),
            "repository/archive.tar.gz" => archive(&app).into_response(),
            "repository/files/app.py" => text(file()),
            "members/all/7" => text(json!({"access_level": 30})),
            _ => StatusCode::NOT_FOUND.into_response(),
        }
    } else if path.starts_with("/bb/workspaces/a/permissions/") {
        page(json!([{"permission": "write"}]))
    } else if let Some(p) = path.strip_prefix("/bb/repositories/a/b/") {
        match p {
            "pullrequests" => page(json!([bitbucket])),
            "pullrequests/1" => text(bitbucket),
            "pullrequests/1/diff" => format!(
                "diff --git a/app.py b/app.py\n--- /dev/null\n+++ b/app.py\n{}",
                patch(&app)
            )
            .into_response(),
            "pullrequests/1/comments" => page(json!(comments)),
            "commits" => page(json!([])),
            p if p == format!("src/{sha}/") => {
                page(json!([{"type": "commit_file", "path": "helpers.py", "size": 10}]))
            }
            p if p.ends_with("/app.py") => app.clone().into_response(),
            p if p.ends_with("/helpers.py") => HELPERS.into_response(),
            _ => StatusCode::NOT_FOUND.into_response(),
        }
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    url
}

struct Api {
    http: reqwest::Client,
    url: String,
    token: String,
}

impl Api {
    async fn post(&self, path: &str, body: Value) -> (u16, Value) {
        let r = self
            .http
            .post(format!("{}{path}", self.url))
            .bearer_auth(&self.token)
            .json(&body)
            .send()
            .await
            .unwrap();
        (r.status().as_u16(), r.json().await.unwrap_or_default())
    }

    async fn get(&self, path: &str) -> Value {
        let r = self.http.get(format!("{}{path}", self.url));
        r.bearer_auth(&self.token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }
}

async fn scenario(host: &str) {
    let state = Arc::new(Fake::default());
    *state.sha.lock().unwrap() = "aaa".into();
    *state.app.lock().unwrap() = start_file();
    let remote = serve(Router::new().fallback(fake).with_state(state.clone())).await;
    let path = std::env::temp_dir().join(format!("helfreview-{host}-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let key = format!("{}.key", path.display());
    let _ = std::fs::remove_file(&key);
    let db = Db::open(path.to_str().unwrap()).unwrap();
    let app = web::App::new(Config::default(), db, Vault::open(&key).unwrap());
    let mut api = Api {
        http: reqwest::Client::new(),
        url: serve(web::router(app.clone())).await,
        token: String::new(),
    };

    // First run: the administrator is created once, in the browser.
    assert_eq!(api.get("/api/state").await["needs_setup"], true);
    let admin = json!({"username": "admin", "password": "correct-horse-battery"});
    assert_eq!(api.post("/api/setup", admin.clone()).await.0, 200);
    assert_eq!(api.post("/api/setup", admin.clone()).await.0, 409);
    api.token = api.post("/api/login", admin).await.1["token"]
        .as_str()
        .unwrap()
        .into();

    // Everything is configured through the API, secrets never come back.
    let url = match host {
        "bitbucket" => format!("{remote}/bb"),
        _ => remote.clone(),
    };
    let connect = format!("/api/connections/{host}");
    assert_eq!(
        api.post(&connect, json!({"url": url, "token": "git-secret"}))
            .await
            .0,
        200
    );
    let moved = api.post(&connect, json!({"url": "http://elsewhere"})).await;
    assert_eq!(
        moved.0, 400,
        "a stored token is not reused for another address"
    );
    for (name, provider) in [
        ("one", "compatible"),
        ("two", "anthropic"),
        ("three", "gemini"),
    ] {
        let m = json!({"name": name, "provider": provider, "base_url": remote, "model": "m", "api_key": "sk-model-secret"});
        assert_eq!(api.post("/api/models", m).await.0, 200);
    }
    let listed = format!(
        "{} {}",
        api.get("/api/models").await,
        api.get("/api/connections").await
    );
    assert!(!listed.contains("secret"));
    let stored = std::fs::read(&path).unwrap();
    let wal = std::fs::read(format!("{}-wal", path.display())).unwrap_or_default();
    for bytes in [stored, wal] {
        assert!(
            !String::from_utf8_lossy(&bytes).contains("-secret"),
            "encrypted at rest"
        );
    }
    let repo = json!({"host": host, "name": "a/b", "policy": {"block_on": "critical"}});
    let added = api.post("/api/repos", repo).await;
    assert_eq!(added.0, 200, "{}", added.1);

    // A sync finds the pull request; all three models find and vote.
    app.sync_repo(1).await.unwrap();
    assert!(app.work_once().await.unwrap());
    assert_eq!(state.prompts.lock().unwrap().len(), 6);
    let overview = api.get("/api/overview").await;
    let pr = overview["prs"][0].clone();
    assert_eq!(pr["review_status"], "done", "{}", pr["error"]);
    let findings = pr["outcome"]["findings"].as_array().unwrap().clone();
    assert_eq!(findings.len(), 1, "{}", pr["outcome"]);
    let sqli = &findings[0];
    assert_eq!(
        (sqli["line"].as_u64(), sqli["verdict"].as_str()),
        (Some(2), Some("confirmed"))
    );
    assert_eq!(pr["outcome"]["rejected"][0]["title"], "noise");
    let inline = |w: &[(String, String, String)]| {
        w.iter()
            .filter(|(_, p, b)| {
                (p.ends_with("/reviews") || p.ends_with("/discussions") || p.ends_with("/comments"))
                    && b.contains("Found by")
            })
            .count()
    };
    assert_eq!(inline(&state.writes.lock().unwrap()), 1);
    let states = |w: &[(String, String, String)]| {
        w.iter()
            .rfind(|(_, p, _)| p.contains("/statuses"))
            .map(|(_, _, b)| b.to_lowercase())
            .unwrap()
    };
    assert!(states(&state.writes.lock().unwrap()).contains("fail"));

    // Automatic fix: branch, commit and pull request in the host's own API.
    state.writes.lock().unwrap().clear();
    let fix = json!({"job_id": pr["job_id"], "fingerprint": sqli["fingerprint"]});
    let proposed = api.post("/api/fix/propose", fix).await;
    assert_eq!(
        (proposed.0, proposed.1["approved"].as_bool()),
        (200, Some(true)),
        "{}",
        proposed.1
    );
    let created = api.post("/api/fix/create", json!({"fix_id": 1})).await;
    assert_eq!(created.0, 200, "{}", created.1);
    let writes = state.writes.lock().unwrap().clone();
    let paths: Vec<&str> = writes
        .iter()
        .map(|w| w.1.rsplit('/').next().unwrap())
        .collect();
    let expected: &[&str] = match host {
        "github" => &["refs", "app.py", "pulls", "comments"],
        "gitlab" => &["commits", "merge_requests", "notes"],
        _ => &["src", "pullrequests", "comments"],
    };
    assert_eq!(paths, expected);

    // `/fp` written on the pull request, read by polling.
    let id = &sqli["fingerprint"].as_str().unwrap()[..8];
    let body = format!("/fp {id} constant input");
    let at = "2099-01-01T00:00:00Z";
    *state.comments.lock().unwrap() = vec![match host {
        "github" => json!({"id": 9, "body": body, "user": {"login": "dev"}, "created_at": at,
            "html_url": "http://x/a/b/pull/1#c", "issue_url": "http://x/issues/1"}),
        "gitlab" => json!({"id": 9, "body": body, "author": {"username": "dev"}, "created_at": at}),
        _ => {
            json!({"id": 9, "content": {"raw": body}, "user": {"account_id": "1:dev", "display_name": "Dev"}, "created_on": at})
        }
    }];
    app.sync_repo(1).await.unwrap();
    app.sync_repo(1).await.unwrap();
    let overview = api.get("/api/overview").await;
    assert_eq!(
        overview["suppressions"].as_array().unwrap().len(),
        1,
        "once"
    );
    assert!(states(&state.writes.lock().unwrap()).contains("success"));

    // The same code, three lines further down and re-indented: never mentioned again, not voted on.
    *state.sha.lock().unwrap() = "bbb".into();
    *state.app.lock().unwrap() =
        format!("x = input()\n# one\n# two\n# three\n{VULNERABLE}\ny = lookup(x)\n");
    state.writes.lock().unwrap().clear();
    state.prompts.lock().unwrap().clear();
    app.sync_repo(1).await.unwrap();
    assert!(app.work_once().await.unwrap());
    let prompts = state.prompts.lock().unwrap().clone();
    assert!(prompts.iter().all(|p| !p.2.contains("\"SQL injection\"")));
    assert!(
        prompts[0].1.contains("constant input"),
        "false positives are taught to the models"
    );
    assert_eq!(inline(&state.writes.lock().unwrap()), 0);
    assert!(states(&state.writes.lock().unwrap()).contains("success"));
    let overview = api.get("/api/overview").await;
    assert!(overview["prs"][0]["outcome"]["findings"][0]["suppression"].is_object());

    // New commit that leaves the file as it was: nothing is sent to any model.
    *state.sha.lock().unwrap() = "ccc".into();
    state.prompts.lock().unwrap().clear();
    app.sync_repo(1).await.unwrap();
    assert!(app.work_once().await.unwrap());
    assert!(state.prompts.lock().unwrap().is_empty(), "incremental");

    // Removing the suppression blocks again; a manual review starts from scratch.
    let s = api.get("/api/overview").await["suppressions"][0]["id"].clone();
    let r = api.http.delete(format!("{}/api/suppressions/{s}", api.url));
    assert_eq!(
        r.bearer_auth(&api.token).send().await.unwrap().status(),
        200
    );
    assert!(states(&state.writes.lock().unwrap()).contains("fail"));
    assert_eq!(
        api.post("/api/review", json!({"repo_id": 1, "number": 1}))
            .await
            .0,
        200
    );
    assert!(app.work_once().await.unwrap());
    assert!(!state.prompts.lock().unwrap().is_empty());

    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(key);
}

#[tokio::test]
async fn github() {
    scenario("github").await;
}

#[tokio::test]
async fn gitlab() {
    scenario("gitlab").await;
}

#[tokio::test]
async fn bitbucket() {
    scenario("bitbucket").await;
}
