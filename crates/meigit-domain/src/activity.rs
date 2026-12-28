use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const ACTIVITY_SCHEMA_VERSION: u32 = 1;
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    PostModel,
    Undo,
    RestoreBackup,
    SavePointRestore,
    RulesUpdate,
    FreezeToggle,
    ApprovalMerged,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Direct,
    Pending,
    Approved,
    Rejected,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActivityEntry {
    pub schema_version: u32,
    pub seq: u64,
    /// Human-readable server-allocated Action ID (e.g. `ACT-0042`).
    pub action_id: String,
    pub action_kind: ActionKind,
    pub author: String,
    pub utc_timestamp: String,
    pub summary: String,
    pub comment: String,
    pub models: Vec<String>,
    pub affected_paths: Vec<String>,
    pub commit_oid: String,
    pub approval_status: ApprovalStatus,
    pub backup_filename: Option<String>,
    pub reverted_action_id: Option<String>,
    /// SHA-256 hex of previous entry's `entry_hash` (hash chain).
    pub prev_hash: String,
    /// SHA-256 hex of this entry's canonical payload (including `prev_hash`).
    pub entry_hash: String,
    /// Base64 Ed25519 signature by the server key over `entry_hash`.
    pub server_sig_b64: Option<String>,
}

#[derive(Debug, Error)]
pub enum ActivityError {
    #[error("chain break at sequence {seq}: expected prev_hash {expected}, found {found}")]
    ChainBreak {
        seq: u64,
        expected: String,
        found: String,
    },
    #[error("entry hash mismatch at {action_id}")]
    HashMismatch { action_id: String },
    #[error("missing server signature on {action_id}")]
    MissingSignature { action_id: String },
    #[error("invalid server signature on {action_id}")]
    InvalidSignature { action_id: String },
    #[error("non-monotonic sequence: expected {expected}, found {found}")]
    NonMonotonicSeq { expected: u64, found: u64 },
    #[error("invalid JSONL line {line}: {source}")]
    Json {
        line: usize,
        source: serde_json::Error,
    },
}

pub fn format_action_id(seq: u64) -> String {
    format!("ACT-{seq:04}")
}

impl ActivityEntry {
    pub fn compute_hash(&self) -> String {
        let mut clone = self.clone();
        clone.entry_hash.clear();
        clone.server_sig_b64 = None;
        let payload = serde_json::to_vec(&clone).unwrap_or_default();
        let digest = Sha256::digest(&payload);
        hex::encode(digest)
    }

    pub fn seal_and_sign(&mut self, server_key: Option<&SigningKey>) {
        self.entry_hash = self.compute_hash();
        if let Some(key) = server_key {
            let sig = key.sign(self.entry_hash.as_bytes());
            self.server_sig_b64 = Some(B64.encode(sig.to_bytes()));
        }
    }

    pub fn verify_signature(&self, server_pubkey_b64: &str) -> Result<(), ActivityError> {
        let sig_b64 = self
            .server_sig_b64
            .as_deref()
            .ok_or_else(|| ActivityError::MissingSignature {
                action_id: self.action_id.clone(),
            })?;
        let sig_bytes = B64
            .decode(sig_b64)
            .map_err(|_| ActivityError::InvalidSignature {
                action_id: self.action_id.clone(),
            })?;
        let sig_arr: [u8; 64] =
            sig_bytes
                .try_into()
                .map_err(|_| ActivityError::InvalidSignature {
                    action_id: self.action_id.clone(),
                })?;
        let pk_bytes = B64
            .decode(server_pubkey_b64)
            .map_err(|_| ActivityError::InvalidSignature {
                action_id: self.action_id.clone(),
            })?;
        let pk_arr: [u8; 32] =
            pk_bytes
                .try_into()
                .map_err(|_| ActivityError::InvalidSignature {
                    action_id: self.action_id.clone(),
                })?;
        let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|_| ActivityError::InvalidSignature {
            action_id: self.action_id.clone(),
        })?;
        vk.verify(self.entry_hash.as_bytes(), &Signature::from_bytes(&sig_arr))
            .map_err(|_| ActivityError::InvalidSignature {
                action_id: self.action_id.clone(),
            })
    }
}

/// Verify an entire append-only activity log for monotonic sequence, hash chain,
/// and optional server Ed25519 signature.
pub fn verify_activity_chain(
    entries: &[ActivityEntry],
    server_pubkey_b64: Option<&str>,
) -> Result<(), ActivityError> {
    let mut expected_prev = GENESIS_HASH.to_string();

    for (expected_seq, entry) in (1u64..).zip(entries.iter()) {
        if entry.seq != expected_seq {
            return Err(ActivityError::NonMonotonicSeq {
                expected: expected_seq,
                found: entry.seq,
            });
        }
        if entry.prev_hash != expected_prev {
            return Err(ActivityError::ChainBreak {
                seq: entry.seq,
                expected: expected_prev,
                found: entry.prev_hash.clone(),
            });
        }
        let computed = entry.compute_hash();
        if computed != entry.entry_hash {
            return Err(ActivityError::HashMismatch {
                action_id: entry.action_id.clone(),
            });
        }
        if let Some(pk) = server_pubkey_b64 {
            entry.verify_signature(pk)?;
        }
        expected_prev = entry.entry_hash.clone();
    }

    Ok(())
}

pub fn parse_activity_jsonl(contents: &str) -> Result<Vec<ActivityEntry>, ActivityError> {
    let mut out = Vec::new();
    for (idx, line) in contents.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry: ActivityEntry =
            serde_json::from_str(trimmed).map_err(|source| ActivityError::Json {
                line: idx + 1,
                source,
            })?;
        out.push(entry);
    }
    Ok(out)
}

/// Export OS-neutral UTF-8 CSV (properly RFC-4180 escaped, LF line endings).
pub fn export_csv(entries: &[ActivityEntry]) -> String {
    let mut out = String::from(
        "action_id,utc_timestamp,author,action_kind,approval_status,models,summary,comment,commit_oid,backup_filename\n",
    );
    for e in entries {
        let row = [
            e.action_id.as_str(),
            e.utc_timestamp.as_str(),
            e.author.as_str(),
            &format!("{:?}", e.action_kind),
            &format!("{:?}", e.approval_status),
            &e.models.join("; "),
            e.summary.as_str(),
            e.comment.as_str(),
            e.commit_oid.as_str(),
            e.backup_filename.as_deref().unwrap_or(""),
        ];
        let escaped: Vec<String> = row.iter().map(|c| csv_escape(c)).collect();
        out.push_str(&escaped.join(","));
        out.push('\n');
    }
    out
}

fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

/// Lightweight print-ready HTML report (zero heavy PDF binary dependency;
/// users can Print -> Save as PDF identically on Windows and Linux).
pub fn export_printable_html(project_name: &str, entries: &[ActivityEntry]) -> String {
    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };
    let mut rows = String::new();
    for e in entries {
        rows.push_str(&format!(
            "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td></tr>\n",
            esc(&e.action_id),
            esc(&e.utc_timestamp),
            esc(&e.author),
            esc(&e.summary),
            esc(&e.comment),
            esc(&e.commit_oid.chars().take(10).collect::<String>()),
        ));
    }
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Activity Log — {}</title>\
        <style>body{{font-family:system-ui,sans-serif;margin:24px;color:#111;}}h1{{font-size:18px;margin-bottom:12px;}}\
        table{{width:100%;border-collapse:collapse;font-size:12px;}}th,td{{text-align:left;padding:6px 8px;border-bottom:1px solid #ddd;}}\
        .mono{{font-family:ui-monospace,monospace;font-variant-numeric:tabular-nums;}}</style></head>\
        <body><h1>{} — Activity Log</h1><table><thead><tr><th>Action</th><th>UTC Time</th><th>Author</th><th>Summary</th><th>Comment</th><th>Ref</th></tr></thead>\
        <tbody>{}</tbody></table></body></html>",
        esc(project_name),
        esc(project_name),
        rows
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn activity_chain_verifies_and_detects_tampering() {
        let key = SigningKey::generate(&mut OsRng);
        let pub_b64 = B64.encode(key.verifying_key().to_bytes());

        let mut e1 = ActivityEntry {
            schema_version: ACTIVITY_SCHEMA_VERSION,
            seq: 1,
            action_id: format_action_id(1),
            action_kind: ActionKind::PostModel,
            author: "Minh".into(),
            utc_timestamp: "2026-12-24T12:00:00Z".into(),
            summary: "Updated Combat AI".into(),
            comment: "Tune dodge window".into(),
            models: vec!["Combat".into()],
            affected_paths: vec!["Models/Combat/ai.rs".into()],
            commit_oid: "abc123".into(),
            approval_status: ApprovalStatus::Direct,
            backup_filename: Some("backup.zip".into()),
            reverted_action_id: None,
            prev_hash: GENESIS_HASH.into(),
            entry_hash: String::new(),
            server_sig_b64: None,
        };
        e1.seal_and_sign(Some(&key));

        let mut e2 = e1.clone();
        e2.seq = 2;
        e2.action_id = format_action_id(2);
        e2.prev_hash = e1.entry_hash.clone();
        e2.comment = "Second change".into();
        e2.seal_and_sign(Some(&key));

        assert!(verify_activity_chain(&[e1.clone(), e2.clone()], Some(&pub_b64)).is_ok());

        let mut forged = e2;
        forged.author = "Owner".into();
        assert!(matches!(
            verify_activity_chain(&[e1, forged], Some(&pub_b64)),
            Err(ActivityError::HashMismatch { .. })
        ));
    }
}
