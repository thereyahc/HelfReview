//! GitHub (and Enterprise), GitLab (and self-managed) and Bitbucket Cloud.
use anyhow::{anyhow, bail, Context, Result};
use reqwest::{Method, RequestBuilder, Response};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Digest;

use crate::diff::{parse_unified, FileDiff};

pub const STATUS_NAME: &str = "helfreview/security";

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Github,
    Gitlab,
    Bitbucket,
}

impl Kind {
    pub fn parse(s: &str) -> Result<Self> {
        serde_json::from_value(json!(s)).map_err(|_| anyhow!("unknown Git host '{s}'"))
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Github => "github",
            Kind::Gitlab => "gitlab",
            Kind::Bitbucket => "bitbucket",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Pr {
    pub number: u64,
    pub title: String,
    pub author: String,
    /// How the host identifies the author when permissions are checked.
    pub author_id: String,
    pub state: String,
    pub branch: String,
    pub sha: String,
    pub url: String,
    pub updated_at: String,
    pub draft: bool,
    /// Repository the head branch lives in (differs from ours for a fork).
    pub head_repo: String,
    pub diff_refs: Value,
}

#[derive(Debug)]
pub struct Commit {
    pub sha: String,
    pub message: String,
    pub author: String,
    pub date: String,
    pub url: String,
}

#[derive(Debug, Clone)]
pub struct Comment {
    pub path: String,
    pub old_path: String,
    pub line: u32,
    pub body: String,
    pub fingerprint: String,
}

#[derive(Clone, Copy)]
pub enum Status {
    Pending,
    Success,
    Failure,
    Error,
}

/// A comment written on a pull request, found by polling.
#[derive(Debug)]
pub struct PrComment {
    /// Unique within the repository.
    pub id: String,
    pub number: u64,
    /// How the host identifies the writer, for permission checks and audit.
    pub user: String,
    pub name: String,
    pub body: String,
    pub created_at: String,
}

/// How to reach one Git platform. An empty `url` means the public service.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Connection {
    pub url: String,
    pub email: String,
    pub token: String,
}

pub struct Host {
    pub kind: Kind,
    repo: String,
    base: String,
    token: String,
    email: String,
    http: reqwest::Client,
}

fn s(v: &Value) -> String {
    v.as_str().unwrap_or("").to_string()
}

impl Host {
    pub fn new(c: &Connection, kind: Kind, repo: &str) -> Result<Self> {
        let repo = repo.trim_matches('/').to_string();
        let valid = repo.split('/').count() >= 2
            && repo.split('/').all(|p| {
                !p.is_empty()
                    && p != "."
                    && p != ".."
                    && p.chars()
                        .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
            });
        if !valid {
            bail!("repository must look like owner/name");
        }
        let url = c.url.trim().trim_end_matches('/');
        let base = match (kind, url) {
            (Kind::Github, "") => "https://api.github.com".to_string(),
            // GitHub Enterprise Server: https://github.example.com
            (Kind::Github, u) if u.ends_with("/api/v3") => u.to_string(),
            (Kind::Github, u) => format!("{u}/api/v3"),
            (Kind::Gitlab, "") => "https://gitlab.com/api/v4".to_string(),
            (Kind::Gitlab, u) => format!("{u}/api/v4"),
            (Kind::Bitbucket, "") => "https://api.bitbucket.org/2.0".to_string(),
            (Kind::Bitbucket, u) => u.to_string(),
        };
        let http = reqwest::Client::builder()
            .user_agent("helfreview")
            .timeout(std::time::Duration::from_secs(60));
        // reqwest drops `Authorization` on redirects to another server, but not GitLab's own token header.
        let http = if kind == Kind::Gitlab {
            http.redirect(reqwest::redirect::Policy::none())
        } else {
            http
        }
        .build()?;
        Ok(Self {
            kind,
            repo,
            base,
            token: c.token.clone(),
            email: c.email.clone(),
            http,
        })
    }

    fn request(&self, method: Method, url: &str) -> Result<RequestBuilder> {
        let url = if url.starts_with("http") {
            // Never send credentials to a different server, even if an API response asks us to.
            if !url.starts_with(&format!("{}/", self.base)) {
                bail!("refusing to follow a link outside {}", self.base);
            }
            url.to_string()
        } else {
            format!("{}{url}", self.base)
        };
        let r = self.http.request(method, url);
        Ok(match self.kind {
            Kind::Github => r
                .bearer_auth(&self.token)
                .header("accept", "application/vnd.github+json"),
            Kind::Gitlab => r.header("private-token", &self.token),
            Kind::Bitbucket if !self.email.is_empty() => {
                r.basic_auth(&self.email, Some(&self.token))
            }
            Kind::Bitbucket => r.bearer_auth(&self.token),
        })
    }

    async fn send(r: RequestBuilder) -> Result<Response> {
        let res = r.send().await?;
        let status = res.status();
        if !status.is_success() {
            let path = res.url().path().to_string();
            let body: String = res
                .text()
                .await
                .unwrap_or_default()
                .chars()
                .take(200)
                .collect();
            bail!("Git host returned {status} for {path}: {body}");
        }
        Ok(res)
    }

    async fn get(&self, url: &str) -> Result<Value> {
        Ok(Self::send(self.request(Method::GET, url)?)
            .await?
            .json()
            .await?)
    }

    async fn post(&self, url: &str, body: Value) -> Result<()> {
        Self::send(self.request(Method::POST, url)?.json(&body)).await?;
        Ok(())
    }

    /// Follow pagination up to `limit` items. `path` may already contain a query.
    async fn list(&self, path: &str, limit: usize) -> Result<Vec<Value>> {
        let mut out = Vec::new();
        let sep = if path.contains('?') { '&' } else { '?' };
        if self.kind == Kind::Bitbucket {
            let mut url = Some(format!("{path}{sep}pagelen=50"));
            while let Some(u) = url.take() {
                let page = self.get(&u).await?;
                out.extend(
                    page["values"]
                        .as_array()
                        .context("unexpected list response")?
                        .iter()
                        .cloned(),
                );
                if out.len() < limit {
                    url = page["next"].as_str().map(String::from);
                }
            }
        } else {
            let size = "per_page";
            for page in 1.. {
                let res = Self::send(
                    self.request(Method::GET, &format!("{path}{sep}{size}=50&page={page}"))?,
                )
                .await?;
                let header = |n: &str| {
                    res.headers()
                        .get(n)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string()
                };
                let more =
                    header("link").contains("rel=\"next\"") || !header("x-next-page").is_empty();
                let batch: Vec<Value> = res.json().await?;
                let empty = batch.is_empty();
                out.extend(batch);
                if empty || !more || out.len() >= limit {
                    break;
                }
            }
        }
        out.truncate(limit);
        Ok(out)
    }

    fn root(&self) -> String {
        match self.kind {
            Kind::Gitlab => format!("/projects/{}", self.repo.replace('/', "%2F")),
            Kind::Bitbucket => format!("/repositories/{}", self.repo),
            _ => format!("/repos/{}", self.repo),
        }
    }

    fn pr(&self, p: &Value) -> Pr {
        let draft = p["draft"].as_bool().unwrap_or(false);
        match self.kind {
            Kind::Github => Pr {
                number: p["number"].as_u64().unwrap_or(0),
                title: s(&p["title"]),
                author: s(&p["user"]["login"]),
                author_id: s(&p["user"]["login"]),
                state: if p["merged_at"].is_string() {
                    "merged".into()
                } else {
                    s(&p["state"])
                },
                branch: s(&p["head"]["ref"]),
                sha: s(&p["head"]["sha"]),
                url: s(&p["html_url"]),
                updated_at: s(&p["updated_at"]),
                head_repo: s(&p["head"]["repo"]["full_name"]),
                draft,
                diff_refs: Value::Null,
            },
            Kind::Gitlab => Pr {
                number: p["iid"].as_u64().unwrap_or(0),
                title: s(&p["title"]),
                author: s(&p["author"]["username"]),
                author_id: s(&p["author"]["username"]),
                state: match p["state"].as_str() {
                    Some("opened") => "open".into(),
                    Some("merged") => "merged".into(),
                    _ => "closed".into(),
                },
                branch: s(&p["source_branch"]),
                sha: s(&p["sha"]),
                url: s(&p["web_url"]),
                updated_at: s(&p["updated_at"]),
                head_repo: if p["source_project_id"] == p["target_project_id"] {
                    self.repo.clone()
                } else {
                    "fork".into()
                },
                draft,
                diff_refs: p["diff_refs"].clone(),
            },
            Kind::Bitbucket => Pr {
                number: p["id"].as_u64().unwrap_or(0),
                title: s(&p["title"]),
                author: s(&p["author"]["display_name"]),
                author_id: s(&p["author"]["account_id"]),
                state: match p["state"].as_str() {
                    Some("OPEN") => "open".into(),
                    Some("MERGED") => "merged".into(),
                    _ => "closed".into(),
                },
                branch: s(&p["source"]["branch"]["name"]),
                sha: s(&p["source"]["commit"]["hash"]),
                url: s(&p["links"]["html"]["href"]),
                updated_at: s(&p["updated_on"]),
                head_repo: s(&p["source"]["repository"]["full_name"]),
                draft,
                diff_refs: Value::Null,
            },
        }
    }

    fn pr_path(&self, number: u64) -> String {
        let segment = match self.kind {
            Kind::Gitlab => "merge_requests",
            Kind::Bitbucket => "pullrequests",
            _ => "pulls",
        };
        format!("{}/{segment}/{number}", self.root())
    }

    pub async fn get_pr(&self, number: u64) -> Result<Pr> {
        Ok(self.pr(&self.get(&self.pr_path(number)).await?))
    }

    pub async fn list_prs(&self, limit: usize) -> Result<Vec<Pr>> {
        let query = match self.kind {
            Kind::Github => "pulls?state=all&sort=updated&direction=desc",
            Kind::Gitlab => "merge_requests?state=all&order_by=updated_at",
            Kind::Bitbucket => {
                "pullrequests?state=OPEN&state=MERGED&state=DECLINED&sort=-updated_on"
            }
        };
        let rows = self
            .list(&format!("{}/{query}", self.root()), limit)
            .await?;
        Ok(rows.iter().map(|p| self.pr(p)).collect())
    }

    pub async fn list_commits(&self, limit: usize) -> Result<Vec<Commit>> {
        let path = if self.kind == Kind::Gitlab {
            "repository/commits"
        } else {
            "commits"
        };
        let rows = self.list(&format!("{}/{path}", self.root()), limit).await?;
        Ok(rows
            .iter()
            .map(|c| match self.kind {
                Kind::Github => Commit {
                    sha: s(&c["sha"]),
                    message: s(&c["commit"]["message"]),
                    author: s(&c["commit"]["author"]["name"]),
                    date: s(&c["commit"]["author"]["date"]),
                    url: s(&c["html_url"]),
                },
                Kind::Gitlab => Commit {
                    sha: s(&c["id"]),
                    message: s(&c["message"]),
                    author: s(&c["author_name"]),
                    date: s(&c["authored_date"]),
                    url: s(&c["web_url"]),
                },
                Kind::Bitbucket => Commit {
                    sha: s(&c["hash"]),
                    message: s(&c["message"]),
                    author: s(&c["author"]["raw"])
                        .split(" <")
                        .next()
                        .unwrap_or("")
                        .to_string(),
                    date: s(&c["date"]),
                    url: s(&c["links"]["html"]["href"]),
                },
            })
            .collect())
    }

    pub async fn files(&self, number: u64) -> Result<Vec<FileDiff>> {
        let pr = self.pr_path(number);
        match self.kind {
            Kind::Github => Ok(self
                .list(&format!("{pr}/files"), 3000)
                .await?
                .iter()
                .map(|f| FileDiff {
                    path: s(&f["filename"]),
                    old_path: f["previous_filename"]
                        .as_str()
                        .unwrap_or(f["filename"].as_str().unwrap_or(""))
                        .to_string(),
                    patch: s(&f["patch"]),
                    incomplete: f["patch"].is_null() && f["additions"].as_u64().unwrap_or(0) > 0,
                    deleted: f["status"] == "removed",
                })
                .collect()),
            Kind::Gitlab => Ok(self
                .list(&format!("{pr}/diffs"), 3000)
                .await?
                .iter()
                .map(|f| FileDiff {
                    path: s(&f["new_path"]),
                    old_path: s(&f["old_path"]),
                    patch: s(&f["diff"]),
                    incomplete: f["too_large"] == json!(true) || f["collapsed"] == json!(true),
                    deleted: f["deleted_file"] == json!(true),
                })
                .collect()),
            Kind::Bitbucket => {
                let text = Self::send(self.request(Method::GET, &format!("{pr}/diff"))?)
                    .await?
                    .text()
                    .await?;
                Ok(parse_unified(&text))
            }
        }
    }

    /// The whole repository at `sha` as `.tar.gz`. None when the host has no archive API.
    pub async fn snapshot(&self, sha: &str) -> Result<Option<Vec<u8>>> {
        const LIMIT: usize = 80_000_000;
        let url = match self.kind {
            Kind::Github => format!("{}/tarball/{sha}", self.root()),
            Kind::Gitlab => format!("{}/repository/archive.tar.gz?sha={sha}", self.root()),
            Kind::Bitbucket => return Ok(None),
        };
        let mut res = Self::send(self.request(Method::GET, &url)?).await?;
        let mut bytes = Vec::new();
        while let Some(chunk) = res.chunk().await? {
            if bytes.len() + chunk.len() > LIMIT {
                bail!("repository archive is larger than {LIMIT} bytes");
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(Some(bytes))
    }

    fn escape(path: &str) -> Result<String> {
        if path.split('/').any(|p| p == ".." || p.is_empty()) {
            bail!("unsafe path");
        }
        Ok(path
            .replace('%', "%25")
            .replace('#', "%23")
            .replace('?', "%3F")
            .replace(' ', "%20"))
    }

    /// One file at `sha` (Bitbucket, which has no archive API).
    pub async fn file(&self, path: &str, sha: &str) -> Result<String> {
        let url = format!("{}/src/{sha}/{}", self.root(), Self::escape(path)?);
        Ok(Self::send(self.request(Method::GET, &url)?)
            .await?
            .text()
            .await?)
    }

    /// Source files of a Bitbucket repository, for cross-file context.
    pub async fn source_paths(&self, sha: &str, limit: usize) -> Result<Vec<String>> {
        const CODE: [&str; 18] = [
            "py", "js", "ts", "tsx", "jsx", "java", "kt", "go", "rs", "rb", "php", "cs", "c",
            "cpp", "h", "scala", "swift", "sql",
        ];
        let rows = self
            .list(&format!("{}/src/{sha}/?max_depth=12", self.root()), 3000)
            .await?;
        Ok(rows
            .iter()
            .filter(|r| r["type"] == "commit_file" && r["size"].as_u64().unwrap_or(0) < 200_000)
            .filter_map(|r| r["path"].as_str())
            .filter(|p| p.rsplit_once('.').is_some_and(|(_, e)| CODE.contains(&e)))
            .take(limit)
            .map(String::from)
            .collect())
    }

    /// (text, version id) of a file at commit `sha`.
    pub async fn contents(&self, path: &str, sha: &str) -> Result<(String, String)> {
        use base64::Engine;
        let decode = |data: &Value| -> Result<String> {
            if data["encoding"] == "none" {
                bail!("the file is too large for an automatic fix");
            }
            let encoded: String = s(&data["content"]).split_whitespace().collect();
            let bytes = base64::engine::general_purpose::STANDARD.decode(encoded)?;
            String::from_utf8(bytes).context("the file is not UTF-8 text")
        };
        match self.kind {
            Kind::Github => {
                let url = format!("{}/contents/{}?ref={sha}", self.root(), Self::escape(path)?);
                let data = self.get(&url).await?;
                Ok((decode(&data)?, s(&data["sha"])))
            }
            Kind::Gitlab => {
                let name = Self::escape(path)?.replace('/', "%2F");
                let url = format!("{}/repository/files/{name}?ref={sha}", self.root());
                let data = self.get(&url).await?;
                Ok((decode(&data)?, s(&data["blob_id"])))
            }
            Kind::Bitbucket => {
                let text = self.file(path, sha).await?;
                let id = hex::encode(sha2::Sha256::digest(text.as_bytes()));
                Ok((text, id))
            }
        }
    }

    /// Commits one changed file to a new branch that starts at `base_sha`, the head of the pull request.
    pub async fn commit_to_new_branch(
        &self,
        path: &str,
        blob: &str,
        content: &str,
        base_sha: &str,
        branch: &str,
        message: &str,
    ) -> Result<()> {
        use base64::Engine;
        let encoded = base64::engine::general_purpose::STANDARD.encode(content);
        match self.kind {
            Kind::Github => {
                let url = format!("{}/contents/{}", self.root(), Self::escape(path)?);
                self.post(
                    &format!("{}/git/refs", self.root()),
                    json!({"ref": format!("refs/heads/{branch}"), "sha": base_sha}),
                )
                .await?;
                let body =
                    json!({"sha": blob, "content": encoded, "branch": branch, "message": message});
                if let Err(e) = Self::send(self.request(Method::PUT, &url)?.json(&body)).await {
                    let reference = format!("{}/git/refs/heads/{branch}", self.root());
                    if let Err(e) =
                        Self::send(self.request(Method::DELETE, &reference)?).await
                    {
                        tracing::warn!("could not remove the empty branch {branch}: {e:#}");
                    }
                    return Err(e);
                }
                Ok(())
            }
            Kind::Gitlab => {
                self.post(
                    &format!("{}/repository/commits", self.root()),
                    json!({"branch": branch, "start_sha": base_sha, "commit_message": message,
                        "actions": [{"action": "update", "file_path": path, "content": encoded, "encoding": "base64"}]}),
                )
                .await
            }
            Kind::Bitbucket => {
                Self::escape(path)?;
                if ["message", "branch", "parents", "author", "files"].contains(&path) {
                    bail!("this file name cannot be changed through the Bitbucket API");
                }
                let form = [
                    ("message", message),
                    ("branch", branch),
                    ("parents", base_sha),
                    (path, content),
                ];
                let url = format!("{}/src", self.root());
                Self::send(self.request(Method::POST, &url)?.form(&form)).await?;
                Ok(())
            }
        }
    }

    /// Returns the web address of the new pull request.
    pub async fn create_pr(
        &self,
        head: &str,
        base: &str,
        title: &str,
        text: &str,
    ) -> Result<String> {
        let (path, body) = match self.kind {
            Kind::Github => (
                "pulls",
                json!({"head": head, "base": base, "title": title, "body": text}),
            ),
            Kind::Gitlab => (
                "merge_requests",
                json!({"source_branch": head, "target_branch": base, "title": title, "description": text}),
            ),
            Kind::Bitbucket => (
                "pullrequests",
                json!({"title": title, "description": text, "source": {"branch": {"name": head}},
                    "destination": {"branch": {"name": base}}}),
            ),
        };
        let request = self.request(Method::POST, &format!("{}/{path}", self.root()))?;
        let data: Value = Self::send(request.json(&body)).await?.json().await?;
        let url = match self.kind {
            Kind::Github => s(&data["html_url"]),
            Kind::Gitlab => s(&data["web_url"]),
            Kind::Bitbucket => s(&data["links"]["html"]["href"]),
        };
        if url.is_empty() {
            bail!("the Git host did not return the address of the new pull request");
        }
        Ok(url)
    }

    /// May this user push to the repository?
    pub async fn can_write(&self, user: &str) -> Result<bool> {
        let extra = if self.kind == Kind::Bitbucket {
            "-_.:{}"
        } else {
            "-_."
        };
        if user.is_empty()
            || !user
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
        {
            return Ok(false);
        }
        match self.kind {
            Kind::Github => {
                let url = format!("{}/collaborators/{user}/permission", self.root());
                let data = self
                    .get(&url)
                    .await
                    .context("could not check permissions")?;
                Ok(matches!(
                    data["permission"].as_str(),
                    Some("admin" | "write")
                ))
            }
            Kind::Gitlab => {
                let found = self.get(&format!("/users?username={user}")).await?;
                let Some(id) = found[0]["id"].as_u64() else {
                    return Ok(false);
                };
                let url = format!("{}/members/all/{id}", self.root());
                // Not a member is a 404.
                let level = self.get(&url).await.map(|m| m["access_level"].as_u64());
                // 30 is Developer.
                Ok(level.ok().flatten().is_some_and(|l| l >= 30))
            }
            Kind::Bitbucket => {
                let (workspace, repo) = self.repo.split_once('/').context("repository name")?;
                let id = user.replace('{', "%7B").replace('}', "%7D");
                let url = format!(
                    "/workspaces/{workspace}/permissions/repositories/{repo}?q=user.account_id%3D%22{id}%22"
                );
                let data = self.get(&url).await.context(
                    "could not check permissions (the token needs repository admin access)",
                )?;
                Ok(matches!(
                    data["values"][0]["permission"].as_str(),
                    Some("admin" | "write")
                ))
            }
        }
    }

    /// Comments on the pull requests in `open`, or on GitHub every comment changed after `since`.
    pub async fn comments_since(&self, since: &str, open: &[u64]) -> Result<Vec<PrComment>> {
        let mut out = Vec::new();
        if self.kind != Kind::Github {
            for &number in open {
                let path = self.pr_path(number);
                let url = if self.kind == Kind::Gitlab {
                    format!("{path}/notes?sort=desc&order_by=updated_at")
                } else {
                    format!("{path}/comments?sort=-created_on")
                };
                for c in self.list(&url, 100).await? {
                    if c["system"] == true || c["deleted"] == true {
                        continue;
                    }
                    let (user, name, body, at) = if self.kind == Kind::Gitlab {
                        let user = s(&c["author"]["username"]);
                        (user.clone(), user, s(&c["body"]), s(&c["created_at"]))
                    } else {
                        (
                            s(&c["user"]["account_id"]),
                            s(&c["user"]["display_name"]),
                            s(&c["content"]["raw"]),
                            s(&c["created_on"]),
                        )
                    };
                    out.push(PrComment {
                        id: format!("{number}-{}", c["id"]),
                        number,
                        user,
                        name,
                        body,
                        created_at: at,
                    });
                }
            }
            return Ok(out);
        }
        for (tag, path, link) in [
            ("i", "issues/comments", "issue_url"),
            ("r", "pulls/comments", "pull_request_url"),
        ] {
            let url = format!(
                "{}/{path}?since={since}&sort=updated&direction=asc",
                self.root()
            );
            for c in self.list(&url, 1000).await? {
                // Comments on plain issues are not ours.
                if !s(&c["html_url"]).contains("/pull/") {
                    continue;
                }
                let Some(number) = s(&c[link]).rsplit('/').next().and_then(|n| n.parse().ok())
                else {
                    continue;
                };
                out.push(PrComment {
                    id: format!("{tag}{}", c["id"]),
                    number,
                    user: s(&c["user"]["login"]),
                    name: s(&c["user"]["login"]),
                    body: s(&c["body"]),
                    created_at: s(&c["created_at"]),
                });
            }
        }
        Ok(out)
    }

    /// A plain comment on the pull request conversation.
    pub async fn comment(&self, number: u64, text: &str) -> Result<()> {
        match self.kind {
            Kind::Github => {
                self.post(
                    &format!("{}/issues/{number}/comments", self.root()),
                    json!({"body": text}),
                )
                .await
            }
            Kind::Gitlab => {
                self.post(
                    &format!("{}/notes", self.pr_path(number)),
                    json!({"body": text}),
                )
                .await
            }
            Kind::Bitbucket => {
                self.post(
                    &format!("{}/comments", self.pr_path(number)),
                    json!({"content": {"raw": text}}),
                )
                .await
            }
        }
    }

    /// Returns the fingerprints that reached the host, even when something later failed.
    pub async fn post_review(
        &self,
        pr: &Pr,
        summary: &str,
        comments: &[Comment],
    ) -> (Vec<String>, Result<()>) {
        let all = || comments.iter().map(|c| c.fingerprint.clone()).collect();
        let path = self.pr_path(pr.number);
        match self.kind {
            Kind::Github => {
                let inline: Vec<Value> = comments
                    .iter()
                    .map(|c| json!({"path": c.path, "line": c.line, "side": "RIGHT", "body": c.body}))
                    .collect();
                let body = json!({"commit_id": pr.sha, "event": "COMMENT", "body": summary, "comments": inline});
                match self.post(&format!("{path}/reviews"), body).await {
                    Ok(()) => (all(), Ok(())),
                    Err(e) => (vec![], Err(e)),
                }
            }
            Kind::Gitlab | Kind::Bitbucket => {
                let (mut posted, mut failed) = (Vec::new(), String::new());
                for c in comments {
                    let result = if self.kind == Kind::Gitlab {
                        let r = &pr.diff_refs;
                        let position = json!({"position_type": "text", "base_sha": r["base_sha"], "start_sha": r["start_sha"],
                            "head_sha": r["head_sha"], "old_path": c.old_path, "new_path": c.path, "new_line": c.line});
                        self.post(
                            &format!("{path}/discussions"),
                            json!({"body": c.body, "position": position}),
                        )
                        .await
                    } else {
                        let body = json!({"content": {"raw": c.body}, "inline": {"path": c.path, "to": c.line}});
                        self.post(&format!("{path}/comments"), body).await
                    };
                    match result {
                        Ok(()) => posted.push(c.fingerprint.clone()),
                        Err(_) => {
                            failed.push_str(&format!("\n- `{}:{}` {}", c.path, c.line, c.body))
                        }
                    }
                }
                let mut text = summary.to_string();
                if !failed.is_empty() {
                    text.push_str(&format!("\n\n**Could not be posted inline:**{failed}"));
                }
                let result = if self.kind == Kind::Gitlab {
                    self.post(&format!("{path}/notes"), json!({"body": text}))
                        .await
                } else {
                    self.post(
                        &format!("{path}/comments"),
                        json!({"content": {"raw": text}}),
                    )
                    .await
                };
                (posted, result)
            }
        }
    }

    /// Commit status. Make it a required check in branch protection to gate merges.
    pub async fn set_status(
        &self,
        sha: &str,
        status: Status,
        description: &str,
        url: &str,
    ) -> Result<()> {
        let i = status as usize;
        let description: String = description.chars().take(140).collect();
        let (path, mut body) = match self.kind {
            Kind::Github => (
                format!("{}/statuses/{sha}", self.root()),
                json!({"state": (["pending", "success", "failure", "error"][i]), "context": STATUS_NAME, "description": description}),
            ),
            Kind::Gitlab => (
                format!("{}/statuses/{sha}", self.root()),
                json!({"state": (["running", "success", "failed", "failed"][i]), "name": STATUS_NAME, "description": description}),
            ),
            Kind::Bitbucket => (
                format!("{}/commit/{sha}/statuses/build", self.root()),
                json!({"state": (["INPROGRESS", "SUCCESSFUL", "FAILED", "FAILED"][i]), "key": "helfreview", "name": STATUS_NAME,
                    "description": description, "url": url}),
            ),
        };
        if self.kind != Kind::Bitbucket && !url.is_empty() {
            body["target_url"] = json!(url);
        }
        self.post(&path, body).await
    }
}
