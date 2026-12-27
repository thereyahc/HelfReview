//! Direct calls to model providers with the customer's own API keys.
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;

#[derive(Default, Clone, Debug)]
pub struct Reply {
    pub text: String,
    pub tokens_in: u64,
    pub tokens_out: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    #[default]
    Openai,
    Anthropic,
    Gemini,
    Azure,
    /// Any server that speaks the OpenAI chat completions API.
    Compatible,
}

impl Provider {
    pub fn default_url(self) -> &'static str {
        match self {
            Provider::Openai => "https://api.openai.com/v1",
            Provider::Anthropic => "https://api.anthropic.com",
            Provider::Gemini => "https://generativelanguage.googleapis.com",
            Provider::Azure | Provider::Compatible => "",
        }
    }
}

#[derive(Clone)]
pub struct Llm {
    /// Shown on findings and votes; unique among the configured models.
    pub name: String,
    pub provider: Provider,
    pub base: String,
    pub model: String,
    pub key: String,
    pub http: reqwest::Client,
}

impl Llm {
    pub fn new(name: &str, provider: Provider, base: &str, model: &str, key: &str) -> Result<Self> {
        let base = match base.trim().trim_end_matches('/') {
            "" => provider.default_url(),
            b => b,
        };
        if base.is_empty() {
            bail!("this provider needs an endpoint URL");
        }
        Ok(Self {
            name: name.into(),
            provider,
            base: base.into(),
            model: model.trim().into(),
            key: key.trim().into(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(600))
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
        })
    }

    fn request(&self, system: &str, user: &str) -> reqwest::RequestBuilder {
        match self.provider {
            Provider::Anthropic => self
                .http
                .post(format!("{}/v1/messages", self.base))
                .header("x-api-key", &self.key)
                .header("anthropic-version", "2023-06-01")
                .json(
                    &json!({"model": self.model, "max_tokens": 8192, "system": system,
                    "messages": [{"role": "user", "content": user}]}),
                ),
            Provider::Gemini => self
                .http
                .post(format!(
                    "{}/v1beta/models/{}:generateContent",
                    self.base,
                    self.model.trim_start_matches("models/")
                ))
                .header("x-goog-api-key", &self.key)
                .json(&json!({"systemInstruction": {"parts": [{"text": system}]},
                    "contents": [{"role": "user", "parts": [{"text": user}]}]})),
            Provider::Openai | Provider::Azure | Provider::Compatible => {
                let body = json!({"model": self.model, "stream": false,
                    "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]});
                if self.provider == Provider::Azure {
                    self.http
                        .post(format!("{}/openai/v1/chat/completions", self.base))
                        .header("api-key", &self.key)
                        .json(&body)
                } else {
                    let r = self.http.post(format!("{}/chat/completions", self.base));
                    if self.key.is_empty() {
                        r.json(&body)
                    } else {
                        r.bearer_auth(&self.key).json(&body)
                    }
                }
            }
        }
    }

    fn parse(&self, d: &Value) -> Result<Reply> {
        let number = |v: &Value| v.as_u64().unwrap_or(0);
        let parts = |list: &Value| {
            list.as_array()
                .into_iter()
                .flatten()
                .filter(|p| p["thought"] != true)
                .filter_map(|p| p["text"].as_str())
                .collect::<String>()
        };
        let (text, cut, tokens_in, tokens_out) = match self.provider {
            Provider::Anthropic => (
                parts(&d["content"]),
                d["stop_reason"] == "max_tokens",
                number(&d["usage"]["input_tokens"]),
                number(&d["usage"]["output_tokens"]),
            ),
            Provider::Gemini => (
                parts(&d["candidates"][0]["content"]["parts"]),
                d["candidates"][0]["finishReason"] == "MAX_TOKENS",
                number(&d["usageMetadata"]["promptTokenCount"]),
                number(&d["usageMetadata"]["candidatesTokenCount"]),
            ),
            _ => (
                d["choices"][0]["message"]["content"]
                    .as_str()
                    .unwrap_or("")
                    .to_string(),
                d["choices"][0]["finish_reason"] == "length",
                number(&d["usage"]["prompt_tokens"]),
                number(&d["usage"]["completion_tokens"]),
            ),
        };
        if cut {
            bail!("the answer was cut off at the model's output limit");
        }
        if text.trim().is_empty() {
            return Err(anyhow!("the model returned no text"));
        }
        Ok(Reply {
            text,
            tokens_in,
            tokens_out,
        })
    }

    pub async fn chat(&self, system: &str, user: &str) -> Result<Reply> {
        for attempt in 0..3u32 {
            let res = self
                .request(system, user)
                .send()
                .await
                .map_err(|e| e.without_url())
                .context("cannot reach the model provider")?;
            let status = res.status();
            if [429, 500, 502, 503, 504, 529].contains(&status.as_u16()) && attempt < 2 {
                tokio::time::sleep(Duration::from_secs(3 << attempt)).await;
                continue;
            }
            if !status.is_success() {
                let text = res.text().await.unwrap_or_default();
                let message = serde_json::from_str::<Value>(&text)
                    .ok()
                    .and_then(|v| v["error"]["message"].as_str().map(String::from))
                    .unwrap_or(text);
                let message: String = message.chars().take(200).collect();
                bail!("the provider returned {status}: {message}");
            }
            let data = res
                .json()
                .await
                .context("the provider did not return JSON")?;
            return self.parse(&data);
        }
        bail!("the request failed after retries")
    }
}
