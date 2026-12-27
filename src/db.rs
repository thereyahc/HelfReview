//! SQLite storage. One process owns the database.
use anyhow::{bail, Result};
use argon2::password_hash::{
    rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
};
use argon2::Argon2;
use rand::RngCore;
use rusqlite::{params, types::ValueRef, Connection, Params};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::sync::Mutex;

const SCHEMA: &str = "
PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, hash TEXT NOT NULL, role TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS repos(id INTEGER PRIMARY KEY, host TEXT NOT NULL, name TEXT NOT NULL COLLATE NOCASE, policy TEXT NOT NULL, UNIQUE(host, name));
CREATE TABLE IF NOT EXISTS prs(repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE, number INTEGER, title TEXT, author TEXT,
  state TEXT, branch TEXT, sha TEXT, url TEXT, updated_at TEXT, draft INTEGER, PRIMARY KEY(repo_id, number));
CREATE TABLE IF NOT EXISTS commits(repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE, sha TEXT, message TEXT, author TEXT,
  date TEXT, url TEXT, PRIMARY KEY(repo_id, sha));
CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY, repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE, number INTEGER,
  sha TEXT, status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, run_after INTEGER NOT NULL, error TEXT, outcome TEXT, full INTEGER NOT NULL DEFAULT 0,
  tokens_in INTEGER DEFAULT 0, tokens_out INTEGER DEFAULT 0, duration_ms INTEGER, created INTEGER, finished INTEGER, UNIQUE(repo_id, number, sha));
CREATE TABLE IF NOT EXISTS posted(repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE, number INTEGER, fingerprint TEXT,
  PRIMARY KEY(repo_id, number, fingerprint));
CREATE TABLE IF NOT EXISTS suppressions(id INTEGER PRIMARY KEY, repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE, path TEXT,
  scope TEXT, code_hash TEXT, category TEXT, fingerprint TEXT, reason TEXT, note TEXT, title TEXT, snippet TEXT, actor TEXT, at INTEGER,
  expires INTEGER);
CREATE TABLE IF NOT EXISTS restored(repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE, fingerprint TEXT,
  PRIMARY KEY(repo_id, fingerprint));
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE, number INTEGER,
  fingerprint TEXT, action TEXT, reason TEXT, note TEXT, actor TEXT, at INTEGER);
CREATE TABLE IF NOT EXISTS models(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, provider TEXT NOT NULL, base_url TEXT NOT NULL,
  model TEXT NOT NULL, api_key TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS fixes(id INTEGER PRIMARY KEY, repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE, number INTEGER,
  fingerprint TEXT, base_sha TEXT, path TEXT, blob TEXT, edits TEXT, diff TEXT, explanation TEXT, author TEXT, votes TEXT, approved INTEGER,
  pr_url TEXT, actor TEXT, at INTEGER);
CREATE TABLE IF NOT EXISTS commands(repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE, comment_id TEXT,
  PRIMARY KEY(repo_id, comment_id));
CREATE TABLE IF NOT EXISTS comment_polls(repo_id INTEGER PRIMARY KEY REFERENCES repos(id) ON DELETE CASCADE, start TEXT, cursor TEXT);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, at INTEGER, actor TEXT, action TEXT, detail TEXT);
";

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// Normalise host timestamps to UTC so they sort correctly.
pub fn utc(s: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(s)
        .map(|d| {
            d.with_timezone(&chrono::Utc)
                .format("%Y-%m-%dT%H:%M:%SZ")
                .to_string()
        })
        .unwrap_or_else(|_| s.to_string())
}

fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

pub fn hash_password(password: &str) -> Result<String> {
    if password.len() < 12 {
        bail!("password must be at least 12 characters");
    }
    let salt = SaltString::generate(&mut OsRng);
    Ok(Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .to_string())
}

pub struct Db(Mutex<Connection>);

impl Db {
    pub fn open(path: &str) -> Result<Self> {
        let con = Connection::open(path)?;
        con.execute_batch(SCHEMA)?;
        // Jobs that were running when the process stopped go back into the queue.
        con.execute(
            "UPDATE jobs SET status='queued', run_after=0 WHERE status='running'",
            [],
        )?;
        Ok(Self(Mutex::new(con)))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn exec(&self, sql: &str, p: impl Params) -> Result<usize> {
        Ok(self.lock().execute(sql, p)?)
    }

    /// Rows as JSON objects.
    pub fn query(&self, sql: &str, p: impl Params) -> Result<Vec<Value>> {
        let con = self.lock();
        let mut stmt = con.prepare(sql)?;
        let names: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
        let rows = stmt.query_map(p, |row| {
            let mut m = Map::new();
            for (i, n) in names.iter().enumerate() {
                let v = match row.get_ref(i)? {
                    ValueRef::Null => Value::Null,
                    ValueRef::Integer(x) => x.into(),
                    ValueRef::Real(x) => x.into(),
                    ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned().into(),
                    ValueRef::Blob(_) => Value::Null,
                };
                m.insert(n.clone(), v);
            }
            Ok(Value::Object(m))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn one(&self, sql: &str, p: impl Params) -> Result<Option<Value>> {
        Ok(self.query(sql, p)?.into_iter().next())
    }

    pub fn audit(&self, actor: &str, action: &str, detail: &str) {
        if let Err(e) = self.exec(
            "INSERT INTO audit(at,actor,action,detail) VALUES(?,?,?,?)",
            params![now(), actor, action, detail],
        ) {
            tracing::error!("audit write failed: {e}");
        }
    }

    pub fn create_user(&self, username: &str, password: &str, role: &str) -> Result<()> {
        if !["admin", "member", "viewer"].contains(&role) || username.trim().is_empty() {
            bail!("need a username and a role of admin, member or viewer");
        }
        let hash = hash_password(password)?;
        self.exec(
            "INSERT INTO users(username,hash,role) VALUES(?,?,?)",
            params![username.trim(), hash, role],
        )?;
        Ok(())
    }

    /// Returns (session token, role). Sessions last 12 hours; only their hash is stored.
    pub fn login(&self, username: &str, password: &str) -> Result<Option<(String, String)>> {
        let Some(user) = self.one(
            "SELECT id,hash,role FROM users WHERE username=?",
            [username],
        )?
        else {
            return Ok(None);
        };
        let ok = PasswordHash::new(user["hash"].as_str().unwrap_or(""))
            .map(|h| {
                Argon2::default()
                    .verify_password(password.as_bytes(), &h)
                    .is_ok()
            })
            .unwrap_or(false);
        if !ok {
            return Ok(None);
        }
        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let token = hex::encode(raw);
        self.exec("DELETE FROM sessions WHERE expires < ?", [now()])?;
        self.exec(
            "INSERT INTO sessions VALUES(?,?,?)",
            params![token_hash(&token), user["id"].as_i64(), now() + 12 * 3600],
        )?;
        Ok(Some((
            token,
            user["role"].as_str().unwrap_or("viewer").to_string(),
        )))
    }

    pub fn session(&self, token: &str) -> Result<Option<Value>> {
        self.one(
            "SELECT u.id,u.username,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires>?",
            params![token_hash(token), now()],
        )
    }

    pub fn logout(&self, token: &str) -> Result<()> {
        self.exec("DELETE FROM sessions WHERE token=?", [token_hash(token)])?;
        Ok(())
    }

    /// One job per PR head. `force` re-runs a finished one; queued jobs for older heads are superseded.
    pub fn enqueue(&self, repo_id: i64, number: u64, sha: &str, force: bool) -> Result<bool> {
        self.exec(
            "UPDATE jobs SET status='superseded' WHERE repo_id=? AND number=? AND sha<>? AND status='queued'",
            params![repo_id, number as i64, sha],
        )?;
        let again = if force {
            "('done','failed','superseded')"
        } else {
            "('superseded')"
        };
        let sql = format!(
            "INSERT INTO jobs(repo_id,number,sha,status,run_after,created) VALUES(?1,?2,?3,'queued',0,?4) \
             ON CONFLICT(repo_id,number,sha) DO UPDATE SET status='queued', attempts=0, run_after=0, error=NULL, created=?4 \
             WHERE jobs.status IN {again}"
        );
        Ok(self.exec(&sql, params![repo_id, number as i64, sha, now()])? == 1)
    }

    /// Atomically take the oldest runnable job.
    pub fn claim(&self) -> Result<Option<Value>> {
        self.one(
            "UPDATE jobs SET status='running', attempts=attempts+1 WHERE id=(SELECT id FROM jobs WHERE status='queued' \
             AND run_after<=?1 ORDER BY created,id LIMIT 1) RETURNING id,repo_id,number,sha,attempts,full",
            [now()],
        )
    }
}
