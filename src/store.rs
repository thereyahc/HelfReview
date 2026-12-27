//! Everything an administrator configures in the dashboard. Keys and tokens are encrypted at rest.
use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::db::now;
use crate::hosts::{Connection, Host, Kind};
use crate::llm::{Llm, Provider};
use crate::review::Suppression;
use crate::web::App;

pub const MAX_MODELS: usize = 5;

/// Encrypts secrets with a key kept in its own file next to the database.
pub struct Vault(Aes256Gcm);

impl Vault {
    pub fn open(path: &str) -> Result<Self> {
        let key = match std::fs::read(path) {
            Ok(key) => key,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let key = Aes256Gcm::generate_key(OsRng).to_vec();
                let mut options = std::fs::OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
                std::io::Write::write_all(&mut options.open(path)?, &key)?;
                key
            }
            Err(e) => return Err(e).context("cannot read the encryption key"),
        };
        if key.len() != 32 {
            bail!("the encryption key file {path} is damaged");
        }
        Ok(Self(Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key))))
    }

    pub fn seal(&self, text: &str) -> Result<String> {
        if text.is_empty() {
            return Ok(String::new());
        }
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let sealed = self
            .0
            .encrypt(&nonce, text.as_bytes())
            .map_err(|_| anyhow!("encryption failed"))?;
        Ok(format!("{}{}", hex::encode(nonce), hex::encode(sealed)))
    }

    pub fn open_text(&self, sealed: &str) -> Result<String> {
        if sealed.is_empty() {
            return Ok(String::new());
        }
        let bytes = hex::decode(sealed)?;
        if bytes.len() < 12 {
            bail!("stored secret is damaged");
        }
        let plain = self
            .0
            .decrypt(Nonce::from_slice(&bytes[..12]), &bytes[12..])
            .map_err(|_| anyhow!("a stored secret cannot be decrypted; enter it again"))?;
        Ok(String::from_utf8(plain)?)
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ModelInput {
    pub id: Option<i64>,
    pub name: String,
    pub provider: Provider,
    pub base_url: String,
    pub model: String,
    pub api_key: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct ConnectionInput {
    pub url: String,
    pub email: String,
    pub token: String,
}

fn text(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or("").to_string()
}

fn check_url(url: &str) -> Result<()> {
    if !url.is_empty() && !url.starts_with("https://") && !url.starts_with("http://") {
        bail!("the address must start with https:// or http://");
    }
    Ok(())
}

impl App {
    pub fn setting(&self, key: &str) -> Result<String> {
        Ok(self
            .db
            .one("SELECT value FROM settings WHERE key=?", [key])?
            .map(|r| text(&r, "value"))
            .unwrap_or_default())
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.db.exec(
            "INSERT INTO settings VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// The address people use to open the dashboard, for links on pull requests.
    pub fn link(&self) -> String {
        match self.setting("public_url").unwrap_or_default() {
            u if u.is_empty() => self
                .cfg
                .or("PUBLIC_URL", "http://localhost:8000")
                .to_string(),
            u => u,
        }
    }

    pub fn connection(&self, kind: Kind) -> Result<Option<Connection>> {
        let stored = self.setting(&format!("connection:{}", kind.as_str()))?;
        if stored.is_empty() {
            return Ok(None);
        }
        let mut c: Connection = serde_json::from_str(&stored)?;
        c.token = self.vault.open_text(&c.token)?;
        Ok(Some(c))
    }

    pub fn save_connection(&self, kind: Kind, input: ConnectionInput) -> Result<()> {
        let url = input.url.trim().trim_end_matches('/').to_string();
        check_url(&url)?;
        let old = self.connection(kind)?;
        let token = match (input.token.trim(), &old) {
            (t, _) if !t.is_empty() => t.to_string(),
            // A stored token is only ever sent to the address it was entered for.
            (_, Some(o)) if o.url == url => o.token.clone(),
            _ => bail!("enter the access token"),
        };
        let c = Connection {
            url,
            email: input.email.trim().to_string(),
            token: self.vault.seal(&token)?,
        };
        self.set_setting(
            &format!("connection:{}", kind.as_str()),
            &serde_json::to_string(&c)?,
        )
    }

    pub fn host(&self, kind: Kind, repo: &str) -> Result<Host> {
        let c = self
            .connection(kind)?
            .with_context(|| format!("connect {} first (Integrations page)", kind.as_str()))?;
        Host::new(&c, kind, repo)
    }

    fn llm(&self, row: &Value) -> Result<Llm> {
        let provider: Provider = serde_json::from_value(row["provider"].clone())?;
        Llm::new(
            &text(row, "name"),
            provider,
            &text(row, "base_url"),
            &text(row, "model"),
            &self.vault.open_text(&text(row, "api_key"))?,
        )
    }

    pub fn models(&self) -> Result<Vec<Llm>> {
        self.db
            .query("SELECT * FROM models ORDER BY id", [])?
            .iter()
            .map(|r| self.llm(r))
            .collect()
    }

    pub fn save_model(&self, m: ModelInput) -> Result<()> {
        let (name, model) = (m.name.trim(), m.model.trim());
        let base = m.base_url.trim().trim_end_matches('/');
        if name.is_empty() || model.is_empty() {
            bail!("a name and a model ID are required");
        }
        if name.len() > 80 || name.chars().any(|c| c.is_control() || c == '`' || c == '|') {
            bail!("the name has characters that are not allowed");
        }
        check_url(base)?;
        let provider = serde_json::to_value(m.provider)?;
        let provider = provider.as_str().context("provider")?;
        let old = match m.id {
            Some(id) => Some(
                self.db
                    .one("SELECT * FROM models WHERE id=?", [id])?
                    .context("no such model")?,
            ),
            None => None,
        };
        if old.is_none() && self.db.query("SELECT 1 FROM models", [])?.len() >= MAX_MODELS {
            bail!("you can connect at most {MAX_MODELS} models");
        }
        let key = match (m.api_key.trim(), &old) {
            (k, _) if !k.is_empty() => self.vault.seal(k)?,
            // Same rule as for Git tokens: a new address needs the key again.
            (_, Some(o)) if text(o, "base_url") == base && text(o, "provider") == provider => {
                text(o, "api_key")
            }
            _ if m.provider == Provider::Compatible => String::new(),
            _ => bail!("enter the API key"),
        };
        Llm::new(name, m.provider, base, model, "")?;
        match m.id {
            Some(id) => self.db.exec(
                "UPDATE models SET name=?,provider=?,base_url=?,model=?,api_key=? WHERE id=?",
                params![name, provider, base, model, key, id],
            )?,
            None => self.db.exec(
                "INSERT INTO models(name,provider,base_url,model,api_key) VALUES(?,?,?,?,?)",
                params![name, provider, base, model, key],
            )?,
        };
        Ok(())
    }

    /// Suppressions of a repository that have not expired.
    pub fn suppressions(&self, repo_id: i64) -> Result<Vec<Suppression>> {
        self.db
            .query(
                "SELECT * FROM suppressions WHERE repo_id=? AND (expires IS NULL OR expires>?) ORDER BY id",
                params![repo_id, now()],
            )?
            .into_iter()
            .map(|r| Ok(serde_json::from_value(r)?))
            .collect()
    }
}
