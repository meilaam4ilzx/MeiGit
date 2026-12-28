use crate::path::sanitize_filename_token;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupFileRecord {
    /// Forward-slash, Unicode NFC repo-relative path.
    pub path: String,
    /// SHA-256 hex of raw file bytes inside the archive (None if path did not exist before).
    pub sha256: Option<String>,
    pub size_bytes: u64,
    pub existed_before: bool,
    /// POSIX executable bit preserved across Windows & Linux restores.
    pub executable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupManifest {
    pub schema_version: u32,
    pub app_version: String,
    pub action_id: String,
    pub action_label: String,
    pub model_name: String,
    pub author: String,
    pub utc_timestamp: String,
    pub source_os: String,
    pub zip_filename: String,
    pub files: Vec<BackupFileRecord>,
    #[serde(default)]
    pub extra: BTreeMap<String, String>,
}

/// Build the human-readable, Windows- and Linux-safe backup zip filename:
/// `YYYY-MM-DD_HH-MM_ID-<ActionID>_Before_<ShortAction-ModelName>_by-<User>.zip`
///
/// The filename is strictly for humans; `manifest.json` inside the zip is the source of truth.
pub fn build_backup_filename(
    when: DateTime<Utc>,
    action_id: &str,
    short_action: &str,
    model_name: &str,
    user: &str,
    collision_suffix: Option<u32>,
) -> String {
    let stamp = when.format("%Y-%m-%d_%H-%M").to_string();
    let id_num = action_id
        .trim_start_matches("ACT-")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(16)
        .collect::<String>();
    let id_part = if id_num.is_empty() {
        "0000".to_string()
    } else {
        id_num
    };
    let action_tok = sanitize_filename_token(short_action, 20);
    let model_tok = sanitize_filename_token(model_name, 28);
    let user_tok = sanitize_filename_token(user, 20);

    let suffix = collision_suffix
        .map(|n| format!("_{n}"))
        .unwrap_or_default();

    let mut name = format!(
        "{stamp}_ID-{id_part}_Before_{action_tok}-{model_tok}_by-{user_tok}{suffix}.zip"
    );

    // Keep filename well under 140 chars so full path on Windows stays < MAX_PATH.
    if name.chars().count() > 136 {
        let model_short = sanitize_filename_token(model_name, 12);
        let user_short = sanitize_filename_token(user, 10);
        name = format!(
            "{stamp}_ID-{id_part}_Before_{action_tok}-{model_short}_by-{user_short}{suffix}.zip"
        );
    }
    name
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn generates_expected_human_readable_name() {
        let ts = Utc.with_ymd_and_hms(2026, 12, 23, 23, 15, 0).unwrap();
        let name = build_backup_filename(ts, "ACT-0042", "Post Model", "CombatAI", "Minh", None);
        assert_eq!(
            name,
            "2026-12-23_23-15_ID-0042_Before_Post-Model-CombatAI_by-Minh.zip"
        );
    }

    #[test]
    fn sanitizes_vietnamese_and_illegal_chars() {
        let ts = Utc.with_ymd_and_hms(2026, 12, 23, 23, 15, 0).unwrap();
        let name = build_backup_filename(ts, "ACT-0007", "Post:Model", "ChiếnĐấu/AI*", "Huy?", Some(2));
        assert!(name.ends_with("_2.zip"));
        assert!(!name.contains(':'));
        assert!(!name.contains('/'));
        assert!(!name.contains('*'));
        assert!(!name.contains('?'));
        assert!(name.contains("ChiếnĐấu-AI"));
    }
}
