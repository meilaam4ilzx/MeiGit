use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RedactionResult {
    pub redacted: String,
    pub redactions_count: usize,
    pub matched_kinds: Vec<String>,
}

const PREFIX_PATTERNS: &[(&str, &str)] = &[
    ("AIza", "google_api_key"),
    ("sk-", "openai_or_anthropic_key"),
    ("ghp_", "github_pat"),
    ("github_pat_", "github_fine_grained_pat"),
    ("glpat-", "gitlab_pat"),
    ("AKIA", "aws_access_key"),
    ("MGIT-", "meigit_invite_key"),
    ("Bearer ", "bearer_token"),
];

/// Deterministic secret scanner and redactor run before outbound AI calls
/// and before exporting logs or diagnostics bundles.
/// Best-effort only — never guaranteed to detect 100% of arbitrary secrets.
pub fn redact_secrets(input: &str) -> RedactionResult {
    let mut output = String::with_capacity(input.len());
    let mut matched_kinds = Vec::new();
    let mut count = 0usize;
    let mut in_pem = false;

    for line in input.lines() {
        if line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----") {
            in_pem = true;
            count += 1;
            push_unique(&mut matched_kinds, "private_key_pem");
            output.push_str("[REDACTED_PRIVATE_KEY]\n");
            continue;
        }
        if in_pem {
            if line.contains("-----END ") {
                in_pem = false;
            }
            continue;
        }

        let mut line_out = line.to_string();

        // Redact env-style key/secret assignments.
        let lower = line_out.to_ascii_lowercase();
        if (lower.contains("api_key=")
            || lower.contains("secret=")
            || lower.contains("password=")
            || lower.contains("token="))
            && !line_out.contains("[REDACTED")
        {
            if let Some(eq_idx) = line_out.find('=') {
                line_out.truncate(eq_idx + 1);
                line_out.push_str("[REDACTED_SECRET]");
                count += 1;
                push_unique(&mut matched_kinds, "env_assignment");
            }
        }

        for (prefix, kind) in PREFIX_PATTERNS {
            while let Some(idx) = line_out.find(prefix) {
                let start = idx;
                let rest = &line_out[start + prefix.len()..];
                let token_len = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                    .map(char::len_utf8)
                    .sum::<usize>();
                if token_len >= 8 {
                    let end = start + prefix.len() + token_len;
                    line_out.replace_range(start..end, &format!("[REDACTED_{}]", kind.to_ascii_uppercase()));
                    count += 1;
                    push_unique(&mut matched_kinds, kind);
                } else {
                    break;
                }
            }
        }

        output.push_str(&line_out);
        output.push('\n');
    }

    if !input.ends_with('\n') && output.ends_with('\n') {
        output.pop();
    }

    RedactionResult {
        redacted: output,
        redactions_count: count,
        matched_kinds,
    }
}

fn push_unique(list: &mut Vec<String>, item: &str) {
    if !list.iter().any(|existing| existing == item) {
        list.push(item.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_tokens_pem_and_env() {
        let sample = "let k = \"sk-1234567890abcdef\";\nAPI_KEY=supersecretvalue\n-----BEGIN PRIVATE KEY-----\nABCDEF\n-----END PRIVATE KEY-----\nhello";
        let res = redact_secrets(sample);
        assert!(!res.redacted.contains("1234567890"));
        assert!(!res.redacted.contains("supersecretvalue"));
        assert!(!res.redacted.contains("ABCDEF"));
        assert!(res.redacted.contains("hello"));
        assert!(res.redactions_count >= 3);
    }
}
