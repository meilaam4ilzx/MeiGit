use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Owner,
    Collaborator,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StatusTone {
    Safe,
    Warning,
    Blocked,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Added,
    Modified,
    Deleted,
    Renamed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileChange {
    pub path: String,
    pub old_path: Option<String>,
    pub kind: ChangeKind,
    pub is_binary: bool,
    pub size_bytes: u64,
    pub model_name: String,
    pub rule_blocked: bool,
    pub block_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModelGroup {
    pub name: String,
    pub display_label: String,
    pub files: Vec<FileChange>,
    pub blocked: bool,
    pub block_reason: Option<String>,
    pub dependency_warnings: Vec<String>,
    pub ai_warnings: Vec<AiWarning>,
    pub claimed_by: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AiWarning {
    pub severity: StatusTone,
    pub message: String,
    pub source: String,
    pub advisory_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemberInfo {
    pub member_id: String,
    pub display_name: String,
    pub role: Role,
    pub path_scopes: Vec<String>,
    pub requires_approval: bool,
    pub last_seen_utc: Option<String>,
    pub unposted_changes: u32,
    pub updates_behind: u32,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SoftClaim {
    pub model_name: String,
    pub member_name: String,
    pub note: String,
    pub expires_at_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SavePoint {
    pub id: String,
    pub name: String,
    pub commit_oid: String,
    pub created_by: String,
    pub created_at_utc: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovalItem {
    pub id: String,
    pub author: String,
    pub branch_name: String,
    pub models: Vec<String>,
    pub comment: String,
    pub summary: String,
    pub submitted_at_utc: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PostPreview {
    pub models: Vec<String>,
    pub files_affected: Vec<String>,
    pub backup_will_be_created: bool,
    pub touches_locked_files: bool,
    pub requires_approval: bool,
    pub dependency_warnings: Vec<String>,
    pub ai_warnings: Vec<AiWarning>,
    pub plain_summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthCheckItem {
    pub id: String,
    pub label: String,
    pub tone: StatusTone,
    pub detail: String,
    pub fix_action_id: Option<String>,
    pub fix_label: Option<String>,
    pub auto_safe: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProjectStatus {
    pub connected: bool,
    pub project_id: String,
    pub project_name: String,
    pub member_name: String,
    pub role: Role,
    pub frozen: bool,
    pub offline: bool,
    pub offline_queue_count: usize,
    pub updates_behind: u32,
    pub rules_version: u64,
    pub tone: StatusTone,
    pub headline: String,
    pub last_update_summary: Option<String>,
    pub pending_recovery: bool,
    pub extra: BTreeMap<String, String>,
}
