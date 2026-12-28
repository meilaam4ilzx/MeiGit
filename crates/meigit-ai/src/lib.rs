use meigit_domain::models::{AiWarning, StatusTone};
use meigit_domain::secrets::redact_secrets;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AiError {
    #[error("AI disabled for this project")]
    Disabled,
    #[error("missing API key for provider")]
    MissingApiKey,
    #[error("AI request failed or timed out: {0}")]
    Transport(String),
    #[error("AI returned malformed output: {0}")]
    Malformed(String),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AiProviderKind {
    None,
    Gemini,
    OpenAi,
    Anthropic,
    LocalOpenAiCompatible,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiConfig {
    pub provider: AiProviderKind,
    pub model: String,
    pub endpoint_override: Option<String>,
    pub max_diff_chars: usize,
    pub timeout_secs: u64,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            provider: AiProviderKind::None,
            model: "gemini-2.5-flash".into(),
            endpoint_override: None,
            max_diff_chars: 12_000,
            timeout_secs: 8,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiReviewRequest {
    pub models: Vec<String>,
    pub advisory_rules: Vec<String>,
    pub diff_snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiReviewResponse {
    pub summary: String,
    pub warnings: Vec<AiWarning>,
    pub used_fallback: bool,
    pub redacted_secrets_count: usize,
}

/// Provider-agnostic advisory AI trait.
/// Hard invariant: AI output can only ADD warnings — never approve a locked-path violation.
pub trait AiClient: Send + Sync {
    fn review(&self, req: &AiReviewRequest) -> Result<AiReviewResponse, AiError>;
}

/// Deterministic zero-network fallback summary generator used when AI is off, offline,
/// timed out, rate-limited, or returns malformed output.
pub fn deterministic_fallback_review(req: &AiReviewRequest, reason: &str) -> AiReviewResponse {
    let summary = if req.models.is_empty() {
        "No models selected.".to_string()
    } else if req.models.len() == 1 {
        format!("Updated {}.", req.models[0])
    } else {
        format!("Updated {}.", req.models.join(", "))
    };
    AiReviewResponse {
        summary,
        warnings: vec![AiWarning {
            severity: StatusTone::Warning,
            message: format!("AI advisory check skipped ({reason}); deterministic lock checks remain active."),
            source: "fallback".into(),
            advisory_only: true,
        }],
        used_fallback: true,
        redacted_secrets_count: 0,
    }
}

pub struct HttpAiClient {
    config: AiConfig,
    api_key: Option<String>,
}

impl HttpAiClient {
    pub fn new(config: AiConfig, api_key: Option<String>) -> Self {
        Self { config, api_key }
    }

    fn prepare_prompt(req: &AiReviewRequest, max_chars: usize) -> (String, usize) {
        let redacted = redact_secrets(&req.diff_snippet);
        let snippet: String = redacted.redacted.chars().take(max_chars).collect();
        let prompt = format!(
            "You are an advisory code-sync reviewer. Output STRICT JSON only: \
            {{\"summary\":\"1-2 short sentences\",\"warnings\":[\"short warning\"]}}.\n\
            Do NOT suggest bypassing locked paths.\n\
            Models: {}\n\
            Advisory rules:\n- {}\n\
            Redacted diff:\n{}",
            req.models.join(", "),
            req.advisory_rules.join("\n- "),
            snippet
        );
        (prompt, redacted.redactions_count)
    }

    fn parse_json_payload(raw_text: &str, redactions: usize) -> Result<AiReviewResponse, AiError> {
        let cleaned = raw_text
            .trim()
            .trim_start_matches("```json")
            .trim_start_matches("```")
            .trim_end_matches("```")
            .trim();
        let v: serde_json::Value =
            serde_json::from_str(cleaned).map_err(|e| AiError::Malformed(e.to_string()))?;
        let summary = v
            .get("summary")
            .and_then(|s| s.as_str())
            .ok_or_else(|| AiError::Malformed("missing summary".into()))?
            .to_string();
        let warnings = v
            .get("warnings")
            .and_then(|w| w.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| item.as_str())
                    .map(|msg| AiWarning {
                        severity: StatusTone::Warning,
                        message: msg.to_string(),
                        source: "ai_advisory".into(),
                        advisory_only: true,
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(AiReviewResponse {
            summary,
            warnings,
            used_fallback: false,
            redacted_secrets_count: redactions,
        })
    }
}

impl AiClient for HttpAiClient {
    fn review(&self, req: &AiReviewRequest) -> Result<AiReviewResponse, AiError> {
        if self.config.provider == AiProviderKind::None {
            return Err(AiError::Disabled);
        }
        let (prompt, redactions) = Self::prepare_prompt(req, self.config.max_diff_chars);
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(self.config.timeout_secs.max(2)))
            .build();

        let raw_text = match self.config.provider {
            AiProviderKind::None => return Err(AiError::Disabled),
            AiProviderKind::Gemini => {
                let key = self.api_key.as_deref().ok_or(AiError::MissingApiKey)?;
                let url = self.config.endpoint_override.clone().unwrap_or_else(|| {
                    format!(
                        "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent",
                        self.config.model
                    )
                });
                let body = serde_json::json!({
                    "contents": [{"parts": [{"text": prompt}]}]
                });
                let resp: serde_json::Value = agent
                    .post(&url)
                    .set("x-goog-api-key", key)
                    .send_json(body)
                    .map_err(|e| AiError::Transport(e.to_string()))?
                    .into_json()
                    .map_err(|e| AiError::Malformed(e.to_string()))?;
                resp.pointer("/candidates/0/content/parts/0/text")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| AiError::Malformed("missing gemini text".into()))?
                    .to_string()
            }
            AiProviderKind::OpenAi | AiProviderKind::LocalOpenAiCompatible => {
                let url = self.config.endpoint_override.clone().unwrap_or_else(|| {
                    if self.config.provider == AiProviderKind::LocalOpenAiCompatible {
                        "http://127.0.0.1:11434/v1/chat/completions".into()
                    } else {
                        "https://api.openai.com/v1/chat/completions".into()
                    }
                });
                let mut request = agent.post(&url);
                if let Some(ref key) = self.api_key {
                    request = request.set("Authorization", &format!("Bearer {key}"));
                } else if self.config.provider == AiProviderKind::OpenAi {
                    return Err(AiError::MissingApiKey);
                }
                let body = serde_json::json!({
                    "model": self.config.model,
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.1
                });
                let resp: serde_json::Value = request
                    .send_json(body)
                    .map_err(|e| AiError::Transport(e.to_string()))?
                    .into_json()
                    .map_err(|e| AiError::Malformed(e.to_string()))?;
                resp.pointer("/choices/0/message/content")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| AiError::Malformed("missing completion text".into()))?
                    .to_string()
            }
            AiProviderKind::Anthropic => {
                let key = self.api_key.as_deref().ok_or(AiError::MissingApiKey)?;
                let url = self
                    .config
                    .endpoint_override
                    .clone()
                    .unwrap_or_else(|| "https://api.anthropic.com/v1/messages".into());
                let body = serde_json::json!({
                    "model": self.config.model,
                    "max_tokens": 512,
                    "messages": [{"role": "user", "content": prompt}]
                });
                let resp: serde_json::Value = agent
                    .post(&url)
                    .set("x-api-key", key)
                    .set("anthropic-version", "2023-06-01")
                    .send_json(body)
                    .map_err(|e| AiError::Transport(e.to_string()))?
                    .into_json()
                    .map_err(|e| AiError::Malformed(e.to_string()))?;
                resp.pointer("/content/0/text")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| AiError::Malformed("missing anthropic text".into()))?
                    .to_string()
            }
        };

        Self::parse_json_payload(&raw_text, redactions)
    }
}

/// Fail-safe wrapper: errors, timeouts, or bad JSON always fall back deterministically.
pub fn safe_review(client: &dyn AiClient, req: &AiReviewRequest) -> AiReviewResponse {
    match client.review(req) {
        Ok(res) => res,
        Err(err) => {
            tracing::warn!(%err, "AI advisory review fell back safely");
            deterministic_fallback_review(req, &err.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_before_prompt_and_falls_back_when_disabled() {
        let req = AiReviewRequest {
            models: vec!["Combat".into()],
            advisory_rules: vec!["Keep HUD API stable".into()],
            diff_snippet: "+const key = 'sk-abcdef1234567890';".into(),
        };
        let (prompt, count) = HttpAiClient::prepare_prompt(&req, 2000);
        assert!(!prompt.contains("abcdef1234567890"));
        assert!(count >= 1);

        let client = HttpAiClient::new(AiConfig::default(), None);
        let res = safe_review(&client, &req);
        assert!(res.used_fallback);
        assert!(res.summary.contains("Combat"));
    }
}
