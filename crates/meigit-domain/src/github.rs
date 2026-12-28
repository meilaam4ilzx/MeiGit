use crate::models::Role;
use serde::{Deserialize, Serialize};

/// GitHub accounts designated as global senior owners inside MeiGit:
/// whenever one of these logins has access to a project, MeiGit grants
/// `Role::Owner` (no approval gate inside the app).
/// Note: GitHub's own server-side repo permissions still apply independently.
pub const SUPER_OWNER_GITHUB_LOGINS: &[&str] = &[];

pub fn is_super_owner_login(login: &str) -> bool {
    SUPER_OWNER_GITHUB_LOGINS
        .iter()
        .any(|s| s.eq_ignore_ascii_case(login.trim()))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitHubUser {
    pub id: u64,
    pub login: String,
    pub display_name: String,
    pub avatar_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RepoMember {
    pub login: String,
    pub display_name: String,
    pub role: Role,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProjectSummary {
    pub id: String,
    pub name: String,
    pub full_name: String,
    pub owner_login: String,
    pub is_private: bool,
    pub is_collab: bool,
    pub clone_url: String,
    pub default_branch: String,
    pub my_role: Role,
    pub local_path: Option<String>,
    pub members: Vec<RepoMember>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceFlowStart {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub expires_in_secs: u64,
    pub interval_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DeviceFlowPoll {
    Pending,
    SlowDown,
    Expired,
    Denied,
    Authorized {
        user: GitHubUser,
        device_token: String,
        role: Role,
        server_pubkey_b64: String,
    },
}
