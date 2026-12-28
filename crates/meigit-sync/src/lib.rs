use chrono::Utc;
use meigit_ai::{safe_review, AiConfig, AiReviewRequest, HttpAiClient};
use meigit_domain::activity::{
    export_csv, export_printable_html, format_action_id, ActionKind, ActivityEntry, ApprovalStatus,
    ACTIVITY_SCHEMA_VERSION, GENESIS_HASH,
};
use meigit_domain::deps::{scan_dependencies, DependencyNote};
use meigit_domain::invite::decode_invite_key;
use meigit_domain::journal::{JournalOpKind, JournalStepState, OperationJournal, RecoveryAction};
use meigit_domain::models::{
    HealthCheckItem, ModelGroup, PostPreview, Role, StatusTone,
};
use meigit_domain::path::normalize_nfc_posix;
use meigit_domain::rules::{
    sign_rules_with_secret_b64, CompiledRules, SyncRulesFile, RULES_FILE_NAME,
};
use meigit_domain::secrets::redact_secrets;
use meigit_git::{BranchSyncStatus, GitClient, GitError, RemoteChangedFile, SavePointInfo};
use meigit_platform::{
    atomic_write_bytes, linux_inotify_max_watches, probe_keyring_available, AppPaths,
    PlatformError,
};
use meigit_vault::{BackupVault, VaultError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("project not configured yet")]
    NotConfigured,
    #[error("project is currently frozen by the Owner")]
    ProjectFrozen,
    #[error("locked or out-of-scope files must be restored before posting: {0:?}")]
    RuleViolation(Vec<String>),
    #[error("rules verification failed: {0}")]
    RulesInvalid(String),
    #[error("invite error: {0}")]
    Invite(String),
    #[error("git error: {0}")]
    Git(#[from] GitError),
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
    #[error("platform error: {0}")]
    Platform(#[from] PlatformError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("network error: {0}")]
    Network(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    pub project_id: String,
    pub project_name: String,
    pub server_url: String,
    pub git_remote_url: String,
    pub repo_path: PathBuf,
    pub vault_path: PathBuf,
    pub branch: String,
    pub member_name: String,
    pub role: Role,
    pub owner_pubkey_b64: String,
    pub server_pubkey_b64: String,
    pub key_epoch: u64,
    pub max_seen_rules_version: u64,
    pub ai_config: AiConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueuedPost {
    pub id: String,
    pub models: Vec<String>,
    pub comment: String,
    pub queued_at_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostOutcome {
    pub action_id: String,
    pub commit_oid: String,
    pub backup_filename: String,
    pub summary: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PullOutcome {
    pub updated: bool,
    pub previous_oid: String,
    pub new_oid: String,
    pub summary: String,
    pub conflicting_files: Vec<String>,
    pub backup_filename: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoTreeEntry {
    pub path: String,
    pub name: String,
    pub is_dir: bool,
    pub depth: usize,
    pub is_locked: bool,
    pub locked_pattern: Option<String>,
}

pub struct SyncEngine {
    paths: AppPaths,
    config: ClientConfig,
    git: GitClient,
    vault: BackupVault,
}

impl SyncEngine {
    pub fn open(paths: AppPaths, config: ClientConfig) -> Result<Self, SyncError> {
        paths.ensure_dirs()?;
        let git = GitClient::new(config.repo_path.clone(), config.branch.clone());
        let vault = BackupVault::new(config.vault_path.clone())?;
        Ok(Self {
            paths,
            config,
            git,
            vault,
        })
    }

    pub fn journal_path(&self) -> PathBuf {
        self.paths.data_dir.join("active-journal.json")
    }

    pub fn offline_queue_path(&self) -> PathBuf {
        self.paths.data_dir.join("offline-queue.json")
    }

    pub fn config_path(paths: &AppPaths) -> PathBuf {
        paths.config_dir.join("client-config.json")
    }

    pub fn save_config(&self) -> Result<(), SyncError> {
        let bytes = serde_json::to_vec_pretty(&self.config)?;
        atomic_write_bytes(&Self::config_path(&self.paths), &bytes)?;
        Ok(())
    }

    pub fn load_rules(&self) -> Result<CompiledRules, SyncError> {
        let path = self.config.repo_path.join(RULES_FILE_NAME);
        let parsed = if path.exists() {
            let raw = fs::read_to_string(&path)?;
            let val: serde_json::Value = serde_json::from_str(&raw)?;
            SyncRulesFile::migrate(val).map_err(|e| SyncError::RulesInvalid(e.to_string()))?
        } else {
            SyncRulesFile::new_open_project(
                &self.config.project_id,
                &self.config.project_name,
                &self.config.member_name,
                Utc::now().to_rfc3339(),
            )
        };
        if !self.config.owner_pubkey_b64.is_empty() && path.exists() {
            parsed
                .verify(
                    &self.config.owner_pubkey_b64,
                    self.config.key_epoch,
                    self.config.max_seen_rules_version,
                )
                .map_err(|e| SyncError::RulesInvalid(e.to_string()))?;
        }
        CompiledRules::compile(parsed).map_err(|e| SyncError::RulesInvalid(e.to_string()))
    }

    pub fn get_rules_file(&self) -> Result<SyncRulesFile, SyncError> {
        Ok(self.load_rules()?.rules)
    }

    /// Save `.syncrules.json` directly into the repo, bump `rules_version`, optionally sign
    /// with the Owner's Ed25519 key (stored only in encrypted local store), and persist config.
    pub fn save_rules_file(
        &mut self,
        mut rules: SyncRulesFile,
        owner_secret_b64: Option<&str>,
    ) -> Result<SyncRulesFile, SyncError> {
        let current_ver = self.load_rules().map(|r| r.rules.rules_version).unwrap_or(0);
        rules.rules_version = current_ver.max(self.config.max_seen_rules_version) + 1;
        rules.updated_at_utc = Utc::now().to_rfc3339();
        rules.updated_by = self.config.member_name.clone();
        rules.signature_b64 = None;

        if let Some(sk) = owner_secret_b64 {
            let pub_b64 = sign_rules_with_secret_b64(&mut rules, sk)
                .map_err(|e| SyncError::RulesInvalid(e.to_string()))?;
            self.config.owner_pubkey_b64 = pub_b64;
        }

        // Validate compilation before writing to disk.
        CompiledRules::compile(rules.clone()).map_err(|e| SyncError::RulesInvalid(e.to_string()))?;

        let json = serde_json::to_string_pretty(&rules)?;
        let path = self.config.repo_path.join(RULES_FILE_NAME);
        atomic_write_bytes(&path, format!("{json}\n").as_bytes())?;
        self.config.max_seen_rules_version = rules.rules_version;
        let _ = self.save_config();
        Ok(rules)
    }

    pub fn set_ai_config(&mut self, ai_config: AiConfig) -> Result<(), SyncError> {
        self.config.ai_config = ai_config;
        self.save_config()
    }

    pub fn repo_path(&self) -> &Path {
        &self.config.repo_path
    }

    pub fn ai_config(&self) -> &AiConfig {
        &self.config.ai_config
    }

    /// Walk the real repository directory tree (excluding heavy build/VCS folders) and
    /// annotate each file/folder with whether it matches an explicit lock rule.
    pub fn list_repo_tree(&self) -> Vec<RepoTreeEntry> {
        let rules = self.load_rules().ok();
        let mut out = Vec::new();
        fn walk(
            root: &Path,
            dir: &Path,
            depth: usize,
            rules: Option<&CompiledRules>,
            out: &mut Vec<RepoTreeEntry>,
        ) {
            if out.len() >= 1500 || depth > 8 {
                return;
            }
            let Ok(rd) = fs::read_dir(dir) else {
                return;
            };
            let mut entries: Vec<_> = rd.flatten().collect();
            entries.sort_by(|a, b| {
                let ad = a.file_type().map(|t| t.is_dir()).unwrap_or(false);
                let bd = b.file_type().map(|t| t.is_dir()).unwrap_or(false);
                match (ad, bd) {
                    (true, false) => std::cmp::Ordering::Less,
                    (false, true) => std::cmp::Ordering::Greater,
                    _ => a.file_name().cmp(&b.file_name()),
                }
            });
            for ent in entries {
                if out.len() >= 1500 {
                    return;
                }
                let name = ent.file_name().to_string_lossy().to_string();
                if matches!(
                    name.as_str(),
                    ".git" | "node_modules" | "target" | "dist" | "__pycache__" | ".venv" | ".next"
                ) {
                    continue;
                }
                let path = ent.path();
                let Ok(ft) = ent.file_type() else { continue };
                if ft.is_symlink() {
                    continue;
                }
                let is_dir = ft.is_dir();
                let Ok(rel) = path.strip_prefix(root) else { continue };
                let rel_str = normalize_nfc_posix(&rel.to_string_lossy());
                let probe = if is_dir {
                    format!("{rel_str}/__meigit_probe__")
                } else {
                    rel_str.clone()
                };
                let locked_pattern = rules.and_then(|r| r.explicit_lock_match(&probe));
                let is_locked = locked_pattern.is_some();
                out.push(RepoTreeEntry {
                    path: rel_str,
                    name,
                    is_dir,
                    depth,
                    is_locked,
                    locked_pattern,
                });
                if is_dir {
                    walk(root, &path, depth + 1, rules, out);
                }
            }
        }
        walk(&self.config.repo_path, &self.config.repo_path, 0, rules.as_ref(), &mut out);
        out
    }

    /// Scan editable text files across the repository for references to locked paths.
    pub fn scan_repo_dependencies(&self) -> Vec<DependencyNote> {
        let Ok(rules) = self.load_rules() else {
            return Vec::new();
        };
        let lock_targets: Vec<String> = rules
            .rules
            .locked_paths
            .iter()
            .filter(|p| {
                let low = p.to_lowercase();
                low != RULES_FILE_NAME && low != "activity.jsonl"
            })
            .cloned()
            .collect();
        if lock_targets.is_empty() {
            return Vec::new();
        }
        let mut texts = Vec::new();
        for ent in self.list_repo_tree() {
            if ent.is_dir || ent.is_locked || texts.len() >= 250 {
                continue;
            }
            let abs = self.config.repo_path.join(&ent.path);
            let Ok(meta) = fs::metadata(&abs) else { continue };
            if meta.len() > 128 * 1024 {
                continue;
            }
            if let Ok(content) = fs::read_to_string(&abs) {
                texts.push((ent.path, content));
            }
        }
        scan_dependencies(&texts, &lock_targets)
    }

    pub fn get_file_diff(
        &self,
        path: &str,
        is_untracked: bool,
        scope: &str,
    ) -> Result<String, SyncError> {
        Ok(self.git.diff_for_file(path, is_untracked, scope)?)
    }

    pub fn list_remote_changed_files(&self) -> Vec<RemoteChangedFile> {
        self.git.list_remote_changed_files()
    }

    pub fn list_savepoints(&self) -> Vec<SavePointInfo> {
        self.git.list_savepoints()
    }

    pub fn create_savepoint(&self, name: &str, note: &str) -> Result<SavePointInfo, SyncError> {
        Ok(self.git.create_savepoint(name, note)?)
    }

    pub fn restore_savepoint(&self, name: &str) -> Result<String, SyncError> {
        let dirty: Vec<String> = self
            .scan_models()
            .unwrap_or_default()
            .into_iter()
            .flat_map(|g| g.files)
            .map(|f| f.path)
            .collect();
        if !dirty.is_empty() {
            let _ = self.vault.create_backup(
                &self.config.repo_path,
                "SAVEPT",
                "Before Restore SavePoint",
                name,
                &self.config.member_name,
                &dirty,
            )?;
        }
        Ok(self.git.restore_savepoint(name)?)
    }

    /// Undo a specific commit by creating a NEW reverting commit (never rewrites history),
    /// backing up affected files first and logging the undo action.
    pub fn undo_commit(
        &self,
        commit_oid: &str,
        action_id: &str,
        auth_header: Option<&str>,
    ) -> Result<PostOutcome, SyncError> {
        let affected = self
            .git
            .changed_files_in_commit(commit_oid)
            .unwrap_or_default();
        let manifest = self.vault.create_backup(
            &self.config.repo_path,
            action_id,
            "Undo",
            "Revert",
            &self.config.member_name,
            &affected,
        )?;
        let msg = format!("Undo {action_id} ({commit_oid})");
        let new_oid = match self.git.revert_commit_new(commit_oid, &msg) {
            Ok(oid) => oid,
            Err(e) => {
                self.git.abort_revert_if_active();
                return Err(SyncError::Git(e));
            }
        };
        let _ = self.git.push_fast_forward(auth_header);
        let new_action_id = format_action_id((Utc::now().timestamp() % 9000 + 1000) as u64);
        let summary = format!("Hoàn tác {action_id} bằng bản đảo ngược mới.");
        let _ = self.append_local_activity(ActivityEntry {
            schema_version: ACTIVITY_SCHEMA_VERSION,
            seq: 1,
            action_id: new_action_id.clone(),
            action_kind: ActionKind::Undo,
            author: self.config.member_name.clone(),
            utc_timestamp: Utc::now().to_rfc3339(),
            summary: summary.clone(),
            comment: msg,
            models: vec!["Undo".into()],
            affected_paths: affected,
            commit_oid: new_oid.clone(),
            approval_status: ApprovalStatus::Direct,
            backup_filename: Some(manifest.zip_filename.clone()),
            reverted_action_id: Some(action_id.into()),
            prev_hash: GENESIS_HASH.into(),
            entry_hash: String::new(),
            server_sig_b64: None,
        });
        Ok(PostOutcome {
            action_id: new_action_id,
            commit_oid: new_oid,
            backup_filename: manifest.zip_filename,
            summary,
            warnings: Vec::new(),
        })
    }

    pub fn undo_last_pull(&self) -> Result<Option<String>, SyncError> {
        let backups = self.vault.list_backups(Some("Get Updates"))?;
        let Some(latest) = backups.first() else {
            return Ok(None);
        };
        self.restore_backup(&latest.zip_filename)
    }

    pub fn export_activity_file(&self, format: &str) -> Result<PathBuf, SyncError> {
        let entries = self.load_combined_activity();
        let exports_dir = self.config.vault_path.join("exports");
        fs::create_dir_all(&exports_dir)?;
        let stamp = Utc::now().format("%Y%m%d_%H%M%S");
        let (ext, content) = if format == "csv" {
            ("csv", export_csv(&entries))
        } else {
            ("html", export_printable_html(&self.config.project_name, &entries))
        };
        let out_path = exports_dir.join(format!("meigit-activity-{stamp}.{ext}"));
        atomic_write_bytes(&out_path, content.as_bytes())?;
        Ok(out_path)
    }

    /// Resolve a file conflict safely after creating a backup of current state.
    pub fn resolve_conflict(&self, mode: &str, paths: &[String]) -> Result<(), SyncError> {
        if paths.is_empty() {
            return Ok(());
        }
        let _ = self.vault.create_backup(
            &self.config.repo_path,
            "CONFLICT",
            "Resolve Conflict",
            mode,
            &self.config.member_name,
            paths,
        )?;
        match mode {
            "theirs" => {
                for p in paths {
                    self.git.restore_file_from_origin(p)?;
                }
            }
            "both" => {
                for p in paths {
                    let abs = self.config.repo_path.join(p);
                    if abs.is_file() {
                        let copy = self.config.repo_path.join(format!("{p}.meigit-mine"));
                        let _ = fs::copy(&abs, copy);
                    }
                    self.git.restore_file_from_origin(p)?;
                }
            }
            _ => {
                // "mine": keep local version untouched (backup already created).
            }
        }
        Ok(())
    }

    /// Redeem a single-use Invite Key over TLS against `meigit-server`.
    /// Never writes the returned device token to config JSON or logs — caller stores it in `SecretStore`.
    pub fn redeem_invite(invite_key: &str) -> Result<(serde_json::Value, String), SyncError> {
        let payload =
            decode_invite_key(invite_key).map_err(|e| SyncError::Invite(e.to_string()))?;
        let url = format!(
            "{}/v1/invites/redeem",
            payload.server_url.trim_end_matches('/')
        );
        let resp: serde_json::Value = ureq::post(&url)
            .send_json(serde_json::json!({ "nonce_hex": payload.nonce_hex }))
            .map_err(|e| SyncError::Network(e.to_string()))?
            .into_json()
            .map_err(|e| SyncError::Network(e.to_string()))?;
        Ok((resp, payload.server_url))
    }

    /// Direct GitHub OAuth Device Flow (zero VPS required).
    pub fn github_direct_start(
        client_id: &str,
    ) -> Result<meigit_domain::github::DeviceFlowStart, SyncError> {
        if client_id.trim().is_empty() {
            return Err(SyncError::Network(
                "Chưa cấu hình GITHUB_CLIENT_ID cho app.".into(),
            ));
        }
        let agent = ureq::AgentBuilder::new()
            .timeout(std::time::Duration::from_secs(12))
            .build();
        let v: serde_json::Value = agent
            .post("https://github.com/login/device/code")
            .set("Accept", "application/json")
            .set("User-Agent", "meigit-desktop/0.1")
            .send_form(&[
                ("client_id", client_id.trim()),
                ("scope", "read:user repo read:org"),
            ])
            .map_err(|e| SyncError::Network(e.to_string()))?
            .into_json()
            .map_err(|e| SyncError::Network(e.to_string()))?;
        Ok(meigit_domain::github::DeviceFlowStart {
            device_code: v.get("device_code").and_then(|x| x.as_str()).unwrap_or("").into(),
            user_code: v.get("user_code").and_then(|x| x.as_str()).unwrap_or("").into(),
            verification_uri: v
                .get("verification_uri")
                .and_then(|x| x.as_str())
                .unwrap_or("https://github.com/login/device")
                .into(),
            expires_in_secs: v.get("expires_in").and_then(|x| x.as_u64()).unwrap_or(900),
            interval_secs: v.get("interval").and_then(|x| x.as_u64()).unwrap_or(5),
        })
    }

    /// Poll GitHub directly for Device Flow completion and fetch user profile.
    pub fn github_direct_poll(
        client_id: &str,
        device_code: &str,
    ) -> Result<meigit_domain::github::DeviceFlowPoll, SyncError> {
        let agent = ureq::AgentBuilder::new()
            .timeout(std::time::Duration::from_secs(12))
            .build();
        let tv: serde_json::Value = agent
            .post("https://github.com/login/oauth/access_token")
            .set("Accept", "application/json")
            .set("User-Agent", "meigit-desktop/0.1")
            .send_form(&[
                ("client_id", client_id.trim()),
                ("device_code", device_code),
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ])
            .map_err(|e| SyncError::Network(e.to_string()))?
            .into_json()
            .map_err(|e| SyncError::Network(e.to_string()))?;
        if let Some(err) = tv.get("error").and_then(|e| e.as_str()) {
            return Ok(match err {
                "authorization_pending" => meigit_domain::github::DeviceFlowPoll::Pending,
                "slow_down" => meigit_domain::github::DeviceFlowPoll::SlowDown,
                "expired_token" => meigit_domain::github::DeviceFlowPoll::Expired,
                "access_denied" => meigit_domain::github::DeviceFlowPoll::Denied,
                other => {
                    let desc = tv
                        .get("error_description")
                        .and_then(|d| d.as_str())
                        .unwrap_or(other);
                    return Err(SyncError::Network(format!("GitHub OAuth: {desc}")));
                }
            });
        }
        let Some(gh_token) = tv.get("access_token").and_then(|t| t.as_str()) else {
            return Ok(meigit_domain::github::DeviceFlowPoll::Pending);
        };
        let uv: serde_json::Value = ureq::get("https://api.github.com/user")
            .set("Authorization", &format!("Bearer {gh_token}"))
            .set("User-Agent", "meigit-desktop/0.1")
            .set("Accept", "application/vnd.github+json")
            .call()
            .map_err(|e| SyncError::Network(e.to_string()))?
            .into_json()
            .map_err(|e| SyncError::Network(e.to_string()))?;
        let login = uv.get("login").and_then(|v| v.as_str()).unwrap_or("user").to_string();
        let display_name = uv
            .get("name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&login)
            .to_string();
        let role = if meigit_domain::github::is_super_owner_login(&login) {
            Role::Owner
        } else {
            Role::Collaborator
        };
        Ok(meigit_domain::github::DeviceFlowPoll::Authorized {
            user: meigit_domain::github::GitHubUser {
                id: uv.get("id").and_then(|v| v.as_u64()).unwrap_or(0),
                login,
                display_name,
                avatar_url: uv.get("avatar_url").and_then(|v| v.as_str()).map(str::to_string),
            },
            device_token: gh_token.to_string(),
            role,
            server_pubkey_b64: String::new(),
        })
    }

    /// Authenticate directly with a user-supplied GitHub Personal Access Token (PAT).
    pub fn github_login_with_token(
        gh_token: &str,
    ) -> Result<meigit_domain::github::GitHubUser, SyncError> {
        let token = gh_token.trim();
        if token.is_empty() {
            return Err(SyncError::Network("Token không được để trống.".into()));
        }
        let agent = ureq::AgentBuilder::new()
            .timeout(std::time::Duration::from_secs(12))
            .build();
        let uv: serde_json::Value = agent
            .get("https://api.github.com/user")
            .set("Authorization", &format!("Bearer {token}"))
            .set("User-Agent", "meigit-desktop/0.1")
            .set("Accept", "application/vnd.github+json")
            .call()
            .map_err(|e| {
                let s = e.to_string();
                if s.contains("401") {
                    SyncError::Network("Token GitHub không hợp lệ hoặc đã hết hạn (401).".into())
                } else {
                    SyncError::Network(s)
                }
            })?
            .into_json()
            .map_err(|e| SyncError::Network(e.to_string()))?;
        let login = uv
            .get("login")
            .and_then(|v| v.as_str())
            .unwrap_or("user")
            .to_string();
        let display_name = uv
            .get("name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&login)
            .to_string();
        Ok(meigit_domain::github::GitHubUser {
            id: uv.get("id").and_then(|v| v.as_u64()).unwrap_or(0),
            login,
            display_name,
            avatar_url: uv
                .get("avatar_url")
                .and_then(|v| v.as_str())
                .map(str::to_string),
        })
    }

    /// Fetch owned, collaboration, and organization repos directly from GitHub API.
    pub fn list_github_direct_projects(
        gh_token: &str,
        my_login: &str,
    ) -> Result<Vec<meigit_domain::github::ProjectSummary>, SyncError> {
        let mut repos: Vec<serde_json::Value> = ureq::get(
            "https://api.github.com/user/repos?affiliation=owner,collaborator,organization_member&per_page=100&sort=updated",
        )
        .set("Authorization", &format!("Bearer {gh_token}"))
        .set("User-Agent", "meigit-desktop/0.1")
        .set("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| SyncError::Network(e.to_string()))?
        .into_json()
        .map_err(|e| SyncError::Network(e.to_string()))?;

        // Also explicitly query /user/orgs -> /orgs/{org}/repos so newly approved
        // organization repos always appear even if omitted by /user/repos.
        let mut seen_ids = std::collections::BTreeSet::new();
        for rv in &repos {
            if let Some(id) = rv.get("id").and_then(|v| v.as_u64()) {
                seen_ids.insert(id);
            }
        }
        if let Ok(org_resp) = ureq::get("https://api.github.com/user/orgs?per_page=100")
            .set("Authorization", &format!("Bearer {gh_token}"))
            .set("User-Agent", "meigit-desktop/0.1")
            .set("Accept", "application/vnd.github+json")
            .call()
        {
            if let Ok(orgs) = org_resp.into_json::<Vec<serde_json::Value>>() {
                for org in orgs {
                    let Some(org_login) = org.get("login").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    if let Ok(rr) = ureq::get(&format!(
                        "https://api.github.com/orgs/{org_login}/repos?per_page=100&sort=updated"
                    ))
                    .set("Authorization", &format!("Bearer {gh_token}"))
                    .set("User-Agent", "meigit-desktop/0.1")
                    .set("Accept", "application/vnd.github+json")
                    .call()
                    {
                        if let Ok(org_repos) = rr.into_json::<Vec<serde_json::Value>>() {
                            for rv in org_repos {
                                let id = rv.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
                                if id != 0 && seen_ids.insert(id) {
                                    repos.push(rv);
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut out = Vec::new();
        for rv in repos {
            let full_name = rv.get("full_name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let name = rv.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let owner_login = rv.pointer("/owner/login").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let is_owner = owner_login.eq_ignore_ascii_case(my_login);
            let is_collab = !is_owner;
            let mut members = Vec::new();
            if is_collab {
                if let Ok(resp) = ureq::get(&format!(
                    "https://api.github.com/repos/{full_name}/collaborators?per_page=30"
                ))
                .set("Authorization", &format!("Bearer {gh_token}"))
                .set("User-Agent", "meigit-desktop/0.1")
                .set("Accept", "application/vnd.github+json")
                .call()
                {
                    if let Ok(list) = resp.into_json::<Vec<serde_json::Value>>() {
                        for c in list {
                            let cl = c.get("login").and_then(|v| v.as_str()).unwrap_or("").to_string();
                            let cr = if cl.eq_ignore_ascii_case(&owner_login)
                                || meigit_domain::github::is_super_owner_login(&cl)
                            {
                                Role::Owner
                            } else {
                                Role::Collaborator
                            };
                            members.push(meigit_domain::github::RepoMember {
                                display_name: cl.clone(),
                                login: cl,
                                role: cr,
                            });
                        }
                    }
                }
            }
            let my_role = if is_owner || meigit_domain::github::is_super_owner_login(my_login) {
                Role::Owner
            } else {
                Role::Collaborator
            };
            out.push(meigit_domain::github::ProjectSummary {
                id: rv.get("id").and_then(|v| v.as_u64()).unwrap_or(0).to_string(),
                name,
                full_name,
                owner_login,
                is_private: rv.get("private").and_then(|v| v.as_bool()).unwrap_or(true),
                is_collab,
                clone_url: rv.get("clone_url").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                default_branch: rv.get("default_branch").and_then(|v| v.as_str()).unwrap_or("main").to_string(),
                my_role,
                local_path: None,
                members,
            });
        }
        Ok(out)
    }

    /// Fetch branch names for a GitHub repository directly.
    pub fn list_github_direct_branches(
        gh_token: &str,
        full_name: &str,
    ) -> Result<Vec<String>, SyncError> {
        let agent = ureq::AgentBuilder::new()
            .timeout(std::time::Duration::from_secs(12))
            .build();
        let url = format!("https://api.github.com/repos/{full_name}/branches?per_page=100");
        let list: Vec<serde_json::Value> = agent
            .get(&url)
            .set("Authorization", &format!("Bearer {gh_token}"))
            .set("User-Agent", "meigit-desktop/0.1")
            .set("Accept", "application/vnd.github+json")
            .call()
            .map_err(|e| SyncError::Network(e.to_string()))?
            .into_json()
            .map_err(|e| SyncError::Network(e.to_string()))?;
        let mut names: Vec<String> = list
            .into_iter()
            .filter_map(|v| v.get("name").and_then(|n| n.as_str()).map(str::to_string))
            .collect();
        names.sort();
        Ok(names)
    }

    /// Option B: Start GitHub OAuth Device Flow via `meigit-server`.
    pub fn github_login_start(
        server_url: &str,
    ) -> Result<meigit_domain::github::DeviceFlowStart, SyncError> {
        let url = format!("{}/v1/auth/github/start", server_url.trim_end_matches('/'));
        let resp = ureq::post(&url)
            .call()
            .map_err(|e| SyncError::Network(e.to_string()))?
            .into_json()
            .map_err(|e| SyncError::Network(e.to_string()))?;
        Ok(resp)
    }

    /// Option B: Poll `meigit-server` for GitHub OAuth Device Flow completion.
    pub fn github_login_poll(
        server_url: &str,
        device_code: &str,
    ) -> Result<meigit_domain::github::DeviceFlowPoll, SyncError> {
        let url = format!("{}/v1/auth/github/poll", server_url.trim_end_matches('/'));
        let resp = ureq::post(&url)
            .send_json(serde_json::json!({ "device_code": device_code }))
            .map_err(|e| SyncError::Network(e.to_string()))?
            .into_json()
            .map_err(|e| SyncError::Network(e.to_string()))?;
        Ok(resp)
    }

    /// Option B: Fetch owned and collaborative projects from `meigit-server`.
    pub fn list_projects(
        server_url: &str,
        device_token: &str,
    ) -> Result<Vec<meigit_domain::github::ProjectSummary>, SyncError> {
        let url = format!("{}/v1/projects", server_url.trim_end_matches('/'));
        let resp = ureq::get(&url)
            .set("Authorization", &format!("Bearer {device_token}"))
            .call()
            .map_err(|e| SyncError::Network(e.to_string()))?
            .into_json()
            .map_err(|e| SyncError::Network(e.to_string()))?;
        Ok(resp)
    }

    fn persist_journal(&self, journal: &OperationJournal) -> Result<(), SyncError> {
        let bytes = serde_json::to_vec_pretty(journal)?;
        atomic_write_bytes(&self.journal_path(), &bytes)?;
        Ok(())
    }

    fn clear_journal(&self) {
        let _ = fs::remove_file(self.journal_path());
    }

    pub fn has_pending_recovery(&self) -> bool {
        self.journal_path().exists()
    }

    pub fn compare_with_remote(&self, auth_header: Option<&str>) -> BranchSyncStatus {
        self.git.compare_with_origin(auth_header)
    }

    pub fn push_unpushed_commits(&self, auth_header: Option<&str>) -> Result<(), SyncError> {
        self.git.push_fast_forward(auth_header)?;
        Ok(())
    }

    pub fn push_single_commit(
        &self,
        commit_oid: &str,
        auth_header: Option<&str>,
    ) -> Result<(), SyncError> {
        self.git.push_single_commit(commit_oid, auth_header)?;
        Ok(())
    }

    /// Safely merge diverged `origin/<branch>` into local HEAD (`--no-ff`).
    pub fn merge_remote_updates(&self, auth_header: Option<&str>) -> Result<PullOutcome, SyncError> {
        let pre_oid = self.git.head_oid().unwrap_or_default();
        self.git.fetch_origin(auth_header)?;
        match self.git.merge_no_ff() {
            Ok(()) => {
                let new_oid = self.git.head_oid().unwrap_or_default();
                Ok(PullOutcome {
                    updated: true,
                    previous_oid: pre_oid,
                    new_oid,
                    summary: "Đã gộp an toàn các bản mới từ GitHub vào nhánh trên máy.".into(),
                    conflicting_files: Vec::new(),
                    backup_filename: None,
                })
            }
            Err(GitError::MergeConflict(files)) => Ok(PullOutcome {
                updated: false,
                previous_oid: pre_oid.clone(),
                new_oid: pre_oid,
                summary: format!(
                    "Gộp gặp xung đột ở {} tệp. Đã hủy gộp tự động để giữ nguyên code của bạn.",
                    files.len()
                ),
                conflicting_files: files,
                backup_filename: None,
            }),
            Err(e) => Err(SyncError::Git(e)),
        }
    }

    /// Owner-only safe overwrite (`--force-with-lease`) with an automatic local backup branch.
    pub fn overwrite_remote_owner(&self, auth_header: Option<&str>) -> Result<String, SyncError> {
        if self.config.role != Role::Owner
            && !meigit_domain::github::is_super_owner_login(&self.config.member_name)
        {
            return Err(SyncError::RulesInvalid(
                "Chỉ Chủ dự án mới được ghi đè nhánh trên GitHub.".into(),
            ));
        }
        let _ = self.git.fetch_origin(auth_header);
        let stamp = Utc::now().format("%Y%m%d-%H%M%S");
        let backup_name = format!("backup/origin-{}-{stamp}", self.config.branch);
        Ok(self
            .git
            .overwrite_remote_with_lease(&backup_name, auth_header)?)
    }

    /// Replay or roll back an interrupted write-ahead journal on startup.
    pub fn recover_if_needed(&self) -> Result<Option<String>, SyncError> {
        let jp = self.journal_path();
        if !jp.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&jp)?;
        let journal: OperationJournal = serde_json::from_str(&raw)?;
        let message = match journal.recovery_plan() {
            RecoveryAction::None => {
                self.clear_journal();
                return Ok(None);
            }
            RecoveryAction::ResumeFinishCleanup => {
                self.clear_journal();
                "Finished cleanup after the last interrupted sync; your posted work is safe.".into()
            }
            RecoveryAction::RollbackLocalFromBackup => {
                if let Some(ref zip_name) = journal.backup_filename {
                    let _ = self.vault.restore_backup(
                        zip_name,
                        &self.config.repo_path,
                        false,
                        &self.config.member_name,
                    )?;
                }
                self.clear_journal();
                "Rolled back an incomplete sync using the safety backup; your previous files are intact.".into()
            }
        };
        Ok(Some(message))
    }

    /// Scan local working tree and group modified files into readable Model cards.
    pub fn scan_models(&self) -> Result<Vec<ModelGroup>, SyncError> {
        let rules = self.load_rules()?;
        let changes = self
            .git
            .scan_changes(&rules, &self.config.member_name, self.config.role)?;

        let mut map: BTreeMap<String, ModelGroup> = BTreeMap::new();
        for mut ch in changes {
            // Enforce explicit file/folder locks against accidental edits for Owners too.
            if !ch.rule_blocked {
                let explicit = rules.explicit_lock_match(&ch.path).or_else(|| {
                    ch.old_path
                        .as_deref()
                        .and_then(|old| rules.explicit_lock_match(old))
                });
                if let Some(pat) = explicit {
                    ch.rule_blocked = true;
                    ch.block_reason = Some(format!(
                        "Tệp nằm trong vùng đã khóa ('{pat}'). Hãy khôi phục hoặc mở khóa ở tab Khóa & Ghi chú AI."
                    ));
                }
            }
            let entry = map.entry(ch.model_name.clone()).or_insert_with(|| ModelGroup {
                name: ch.model_name.clone(),
                display_label: if ch.rule_blocked {
                    format!("Đang bị khóa: {}", ch.model_name)
                } else if ch.kind == meigit_domain::models::ChangeKind::Added {
                    format!("Mới: {}", ch.model_name)
                } else {
                    format!("Đã sửa: {}", ch.model_name)
                },
                files: Vec::new(),
                blocked: false,
                block_reason: None,
                dependency_warnings: Vec::new(),
                ai_warnings: Vec::new(),
                claimed_by: None,
            });
            if ch.rule_blocked {
                entry.blocked = true;
                if entry.block_reason.is_none() {
                    entry.block_reason = ch.block_reason.clone();
                }
            }
            entry.files.push(ch);
        }

        // Attach deterministic dependency warnings (locked-area references).
        for group in map.values_mut() {
            let mut texts = Vec::new();
            for f in &group.files {
                if !f.is_binary {
                    let abs = self.config.repo_path.join(&f.path);
                    if let Ok(content) = fs::read_to_string(&abs) {
                        texts.push((f.path.clone(), content));
                    }
                }
            }
            for note in scan_dependencies(&texts, &rules.rules.locked_paths) {
                group.dependency_warnings.push(note.note);
            }
        }

        Ok(map.into_values().collect())
    }

    /// Build plain-language "What will happen" pre-post preview before confirming.
    pub fn preview_post(&self, selected_models: &[String]) -> Result<PostPreview, SyncError> {
        let groups = self.scan_models()?;
        let mut files = Vec::new();
        let mut touches_locked = false;
        let mut dep_warnings = Vec::new();
        for g in &groups {
            if selected_models.contains(&g.name) {
                if g.blocked {
                    touches_locked = true;
                }
                for f in &g.files {
                    files.push(f.path.clone());
                }
                dep_warnings.extend(g.dependency_warnings.clone());
            }
        }
        let rules = self.load_rules()?;
        let requires_approval =
            self.config.role != Role::Owner && rules.requires_approval(&self.config.member_name);
        let summary = if touches_locked {
            "Blocked: selected files touch a protected area. Restore Protected Files first.".into()
        } else if requires_approval {
            format!(
                "{} file(s) will be backed up and sent for Owner approval.",
                files.len()
            )
        } else {
            format!(
                "{} file(s) will be backed up and posted safely.",
                files.len()
            )
        };
        Ok(PostPreview {
            models: selected_models.to_vec(),
            files_affected: files,
            backup_will_be_created: true,
            touches_locked_files: touches_locked,
            requires_approval,
            dependency_warnings: dep_warnings,
            ai_warnings: Vec::new(),
            plain_summary: summary,
        })
    }

    /// Post ONLY explicitly selected individual file paths (supports per-file posting!).
    pub fn post_selected_paths(
        &self,
        requested_paths: &[String],
        comment: &str,
        ai_api_key: Option<String>,
        auth_header: Option<&str>,
    ) -> Result<PostOutcome, SyncError> {
        let rules = self.load_rules()?;
        if rules.rules.frozen && self.config.role != Role::Owner {
            return Err(SyncError::ProjectFrozen);
        }
        let groups = self.scan_models()?;
        let mut selected_paths = Vec::new();
        let mut blocked_paths = Vec::new();
        let mut warnings = Vec::new();
        let mut touched_models = Vec::new();

        for g in &groups {
            let mut used = false;
            for f in &g.files {
                if !requested_paths.contains(&f.path) {
                    continue;
                }
                used = true;
                if f.rule_blocked {
                    blocked_paths.push(f.path.clone());
                } else {
                    selected_paths.push(f.path.clone());
                }
            }
            if used {
                touched_models.push(g.name.clone());
                warnings.extend(g.dependency_warnings.clone());
            }
        }
        if !blocked_paths.is_empty() {
            return Err(SyncError::RuleViolation(blocked_paths));
        }
        if selected_paths.is_empty() {
            return Err(SyncError::RulesInvalid(
                "Chưa có tệp hợp lệ nào được chọn để đăng.".into(),
            ));
        }
        self.execute_post_saga(
            &touched_models,
            selected_paths,
            warnings,
            comment,
            ai_api_key,
            auth_header,
            &rules,
        )
    }

    /// Execute the transactional Selective Post saga with write-ahead journaling,
    /// backup-first invariant, optional advisory AI check, and retry loop on remote-moved.
    pub fn post_selected(
        &self,
        selected_models: &[String],
        comment: &str,
        ai_api_key: Option<String>,
        auth_header: Option<&str>,
    ) -> Result<PostOutcome, SyncError> {
        let rules = self.load_rules()?;
        if rules.rules.frozen && self.config.role != Role::Owner {
            return Err(SyncError::ProjectFrozen);
        }
        let groups = self.scan_models()?;

        let mut selected_paths = Vec::new();
        let mut blocked_paths = Vec::new();
        let mut warnings = Vec::new();

        for g in &groups {
            if !selected_models.contains(&g.name) {
                continue;
            }
            for f in &g.files {
                if f.rule_blocked {
                    blocked_paths.push(f.path.clone());
                } else {
                    selected_paths.push(f.path.clone());
                }
            }
            warnings.extend(g.dependency_warnings.clone());
        }

        if !blocked_paths.is_empty() {
            return Err(SyncError::RuleViolation(blocked_paths));
        }
        self.execute_post_saga(
            selected_models,
            selected_paths,
            warnings,
            comment,
            ai_api_key,
            auth_header,
            &rules,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_post_saga(
        &self,
        selected_models: &[String],
        selected_paths: Vec<String>,
        mut warnings: Vec<String>,
        comment: &str,
        ai_api_key: Option<String>,
        auth_header: Option<&str>,
        rules: &CompiledRules,
    ) -> Result<PostOutcome, SyncError> {

        let idem_key = Uuid::new_v4().to_string();
        let mut journal = OperationJournal::new(
            &idem_key,
            JournalOpKind::SelectivePost,
            Utc::now().to_rfc3339(),
            &["rules_check", "ai_review", "backup", "commit", "push", "log"],
        );
        journal.affected_paths = selected_paths.clone();
        journal.pre_head_oid = self.git.head_oid().ok();
        journal.mark_step("rules_check", JournalStepState::Done, None);
        self.persist_journal(&journal)?;

        // Advisory AI check (fail-safe; never overrides deterministic lock rules).
        let ai_summary = if rules.rules.cloud_ai_enabled
            && !selected_paths.iter().any(|p| rules.is_ai_excluded(p))
        {
            let diff = self.git.diff_for_paths(&selected_paths).unwrap_or_default();
            let client = HttpAiClient::new(self.config.ai_config.clone(), ai_api_key);
            let res = safe_review(
                &client,
                &AiReviewRequest {
                    models: selected_models.to_vec(),
                    advisory_rules: rules.rules.advisory_rules.clone(),
                    diff_snippet: diff,
                },
            );
            for w in res.warnings {
                warnings.push(w.message);
            }
            res.summary
        } else {
            format!("Updated {}.", selected_models.join(", "))
        };
        journal.mark_step("ai_review", JournalStepState::Done, None);
        self.persist_journal(&journal)?;

        // Backup BEFORE modifying/committing anything.
        let model_label = selected_models.join("-");
        let manifest = self.vault.create_backup(
            &self.config.repo_path,
            "PENDING",
            "Post Model",
            &model_label,
            &self.config.member_name,
            &selected_paths,
        )?;
        journal.backup_filename = Some(manifest.zip_filename.clone());
        journal.mark_step("backup", JournalStepState::Done, Some(manifest.zip_filename.clone()));
        self.persist_journal(&journal)?;

        // Commit selected paths only.
        let commit_oid = self
            .git
            .commit_selected(&selected_paths, comment, &idem_key)?;
        journal.candidate_commit_oid = Some(commit_oid.clone());
        journal.mark_step("commit", JournalStepState::Done, Some(commit_oid.clone()));
        self.persist_journal(&journal)?;

        // Push fast-forward only with safe retry once if remote moved.
        let mut attempts = 0;
        loop {
            match self.git.push_fast_forward(auth_header) {
                Ok(()) => break,
                Err(GitError::RemoteMoved) if attempts < 2 => {
                    attempts += 1;
                    let _ = self.git.fetch_origin(auth_header);
                    continue;
                }
                Err(e) => {
                    journal.mark_step("push", JournalStepState::Failed, Some(e.to_string()));
                    self.persist_journal(&journal)?;
                    return Err(SyncError::Git(e));
                }
            }
        }

        // Explicit commit point reached!
        journal.committed_remote = true;
        journal.mark_step("push", JournalStepState::Done, None);
        self.persist_journal(&journal)?;

        let action_id = format_action_id((Utc::now().timestamp() % 9000 + 1000) as u64);
        let _ = self.append_local_activity(ActivityEntry {
            schema_version: ACTIVITY_SCHEMA_VERSION,
            seq: 1,
            action_id: action_id.clone(),
            action_kind: ActionKind::PostModel,
            author: self.config.member_name.clone(),
            utc_timestamp: Utc::now().to_rfc3339(),
            summary: ai_summary.clone(),
            comment: comment.to_string(),
            models: selected_models.to_vec(),
            affected_paths: selected_paths,
            commit_oid: commit_oid.clone(),
            approval_status: ApprovalStatus::Direct,
            backup_filename: Some(manifest.zip_filename.clone()),
            reverted_action_id: None,
            prev_hash: GENESIS_HASH.into(),
            entry_hash: String::new(),
            server_sig_b64: None,
        });

        journal.mark_step("log", JournalStepState::Done, None);
        journal.completed = true;
        self.clear_journal();

        Ok(PostOutcome {
            action_id,
            commit_oid,
            backup_filename: manifest.zip_filename,
            summary: ai_summary,
            warnings,
        })
    }

    /// Restore ONLY violating/protected edits back to HEAD after creating a safety backup.
    /// Valid work in Allowed paths remains untouched.
    pub fn restore_protected_files(&self) -> Result<(usize, Option<String>), SyncError> {
        let groups = self.scan_models()?;
        let violating: Vec<String> = groups
            .into_iter()
            .flat_map(|g| g.files)
            .filter(|f| f.rule_blocked)
            .map(|f| f.path)
            .collect();
        if violating.is_empty() {
            return Ok((0, None));
        }
        let manifest = self.vault.create_backup(
            &self.config.repo_path,
            "PROTECT",
            "Restore Protected",
            "Protected",
            &self.config.member_name,
            &violating,
        )?;
        self.git.restore_paths_to_head(&violating)?;
        Ok((violating.len(), Some(manifest.zip_filename)))
    }

    /// Smart Pull: protects unfinished local work invisibly (backup -> fetch -> ff-only -> restore).
    pub fn get_updates(&self, auth_header: Option<&str>) -> Result<PullOutcome, SyncError> {
        let pre_oid = self.git.head_oid().unwrap_or_default();
        let dirty_groups = self.scan_models()?;
        let dirty_paths: Vec<String> = dirty_groups
            .iter()
            .flat_map(|g| &g.files)
            .map(|f| f.path.clone())
            .collect();

        let backup_name = if !dirty_paths.is_empty() {
            let m = self.vault.create_backup(
                &self.config.repo_path,
                "PULL",
                "Get Updates",
                "LocalWork",
                &self.config.member_name,
                &dirty_paths,
            )?;
            Some(m.zip_filename)
        } else {
            None
        };

        self.git.fetch_origin(auth_header)?;
        let behind = self.git.count_behind_origin().unwrap_or(0);
        if behind == 0 {
            return Ok(PullOutcome {
                updated: false,
                previous_oid: pre_oid.clone(),
                new_oid: pre_oid,
                summary: "Already up to date. No new teammate updates.".into(),
                conflicting_files: Vec::new(),
                backup_filename: backup_name,
            });
        }

        if let Err(err) = self.git.merge_fast_forward_only() {
            return Ok(PullOutcome {
                updated: false,
                previous_oid: pre_oid.clone(),
                new_oid: pre_oid,
                summary: format!("Could not apply updates cleanly: {err}. Local work is backed up."),
                conflicting_files: dirty_paths,
                backup_filename: backup_name,
            });
        }

        let new_oid = self.git.head_oid().unwrap_or_default();
        Ok(PullOutcome {
            updated: true,
            previous_oid: pre_oid,
            new_oid,
            summary: format!("Applied {behind} new teammate update(s). Local unfinished work kept intact."),
            conflicting_files: Vec::new(),
            backup_filename: backup_name,
        })
    }

    /// Queue a post while offline so it runs automatically (re-validated first) on reconnect.
    pub fn queue_offline_post(&self, models: Vec<String>, comment: String) -> Result<QueuedPost, SyncError> {
        let mut queue = self.load_offline_queue()?;
        let item = QueuedPost {
            id: Uuid::new_v4().to_string(),
            models,
            comment,
            queued_at_utc: Utc::now().to_rfc3339(),
        };
        queue.push(item.clone());
        atomic_write_bytes(&self.offline_queue_path(), &serde_json::to_vec_pretty(&queue)?)?;
        Ok(item)
    }

    pub fn load_offline_queue(&self) -> Result<Vec<QueuedPost>, SyncError> {
        let path = self.offline_queue_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        Ok(serde_json::from_str(&fs::read_to_string(path)?)?)
    }

    /// One-button Health Check covering repo, rules signature, collisions, vault,
    /// keyring availability, git/LFS presence, and Linux inotify watch limit.
    pub fn run_health_check(&self) -> Vec<HealthCheckItem> {
        let mut items = Vec::new();

        match GitClient::probe_git_version() {
            Ok(ver) => items.push(HealthCheckItem {
                id: "git".into(),
                label: "Sync engine (Git)".into(),
                tone: StatusTone::Safe,
                detail: format!("{ver} ready."),
                fix_action_id: None,
                fix_label: None,
                auto_safe: true,
            }),
            Err(_) => items.push(HealthCheckItem {
                id: "git".into(),
                label: "Sync engine (Git)".into(),
                tone: StatusTone::Blocked,
                detail: "The background sync engine is missing from this computer.".into(),
                fix_action_id: Some("open_git_help".into()),
                fix_label: Some("View Install Help".into()),
                auto_safe: false,
            }),
        }

        match self.load_rules() {
            Ok(r) => items.push(HealthCheckItem {
                id: "rules".into(),
                label: "Rules verification".into(),
                tone: StatusTone::Safe,
                detail: format!("Rules v{} verified.", r.rules.rules_version),
                fix_action_id: None,
                fix_label: None,
                auto_safe: true,
            }),
            Err(e) => items.push(HealthCheckItem {
                id: "rules".into(),
                label: "Rules verification".into(),
                tone: StatusTone::Blocked,
                detail: format!("Rules failed verification: {e}"),
                fix_action_id: Some("refresh_rules".into()),
                fix_label: Some("Refresh Rules".into()),
                auto_safe: true,
            }),
        }

        let collisions = self.git.scan_collisions().unwrap_or_default();
        if collisions.is_empty() {
            items.push(HealthCheckItem {
                id: "collisions".into(),
                label: "Cross-OS filenames".into(),
                tone: StatusTone::Safe,
                detail: "No case or Unicode filename collisions found.".into(),
                fix_action_id: None,
                fix_label: None,
                auto_safe: true,
            });
        } else {
            items.push(HealthCheckItem {
                id: "collisions".into(),
                label: "Cross-OS filenames".into(),
                tone: StatusTone::Blocked,
                detail: format!("Found {} filename collision(s) incompatible across Windows/Linux.", collisions.len()),
                fix_action_id: Some("open_details".into()),
                fix_label: Some("View Files".into()),
                auto_safe: false,
            });
        }

        let keyring_ok = probe_keyring_available();
        items.push(HealthCheckItem {
            id: "keyring".into(),
            label: "Secure key storage".into(),
            tone: if keyring_ok { StatusTone::Safe } else { StatusTone::Warning },
            detail: if keyring_ok {
                "OS keychain is available.".into()
            } else {
                "No OS keychain detected; encrypted passphrase vault required.".into()
            },
            fix_action_id: if keyring_ok { None } else { Some("setup_vault_passphrase".into()) },
            fix_label: if keyring_ok { None } else { Some("Set Vault Passphrase".into()) },
            auto_safe: false,
        });

        if let Some(max_watches) = linux_inotify_max_watches() {
            let low = max_watches < 65_536;
            items.push(HealthCheckItem {
                id: "inotify".into(),
                label: "Linux file-watch limit".into(),
                tone: if low { StatusTone::Warning } else { StatusTone::Safe },
                detail: if low {
                    format!("Limit is {max_watches}; large projects work better at >= 65536.")
                } else {
                    format!("Limit is {max_watches}.")
                },
                fix_action_id: if low { Some("copy_inotify_cmd".into()) } else { None },
                fix_label: if low { Some("Copy Fix Command".into()) } else { None },
                auto_safe: false,
            });
        }

        let backup_count = self.vault.list_backups(None).map(|v| v.len()).unwrap_or(0);
        items.push(HealthCheckItem {
            id: "vault".into(),
            label: "Backup vault".into(),
            tone: StatusTone::Safe,
            detail: format!("{backup_count} backup archive(s) indexed."),
            fix_action_id: Some("open_backups".into()),
            fix_label: Some("Open Folder".into()),
            auto_safe: true,
        });

        if self.has_pending_recovery() {
            items.push(HealthCheckItem {
                id: "recovery".into(),
                label: "Recovery journal".into(),
                tone: StatusTone::Warning,
                detail: "An interrupted sync journal is waiting to recover.".into(),
                fix_action_id: Some("run_recovery".into()),
                fix_label: Some("Recover Safely".into()),
                auto_safe: true,
            });
        }

        items
    }

    pub fn export_redacted_diagnostics(&self) -> String {
        let report = serde_json::json!({
            "os": meigit_platform::current_os_name(),
            "project_id": self.config.project_id,
            "branch": self.config.branch,
            "role": self.config.role,
            "health": self.run_health_check(),
            "offline_queue_count": self.load_offline_queue().map(|q| q.len()).unwrap_or(0),
            "pending_recovery": self.has_pending_recovery(),
            "lfs_installed": GitClient::probe_lfs_installed(),
        });
        let raw = serde_json::to_string_pretty(&report).unwrap_or_default();
        redact_secrets(&raw).redacted
    }

    /// Reset local app state (config/cache/journal) WITHOUT ever touching project files.
    pub fn reset_local_app_state(paths: &AppPaths) -> Result<(), SyncError> {
        for f in [
            paths.config_dir.join("client-config.json"),
            paths.data_dir.join("active-journal.json"),
            paths.data_dir.join("offline-queue.json"),
            paths.data_dir.join("local-activity-cache.json"),
        ] {
            if f.exists() {
                let _ = fs::remove_file(f);
            }
        }
        Ok(())
    }

    fn activity_cache_path(&self) -> PathBuf {
        let proj: String = self
            .config
            .project_id
            .chars()
            .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        let br: String = self
            .config
            .branch
            .chars()
            .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        self.paths
            .data_dir
            .join(format!("local-activity-{proj}-{br}.json"))
    }

    fn append_local_activity(&self, mut entry: ActivityEntry) -> Result<(), SyncError> {
        let cache_path = self.activity_cache_path();
        let mut entries: Vec<ActivityEntry> = if cache_path.exists() {
            serde_json::from_str(&fs::read_to_string(&cache_path)?)?
        } else {
            Vec::new()
        };
        entry.seq = entries.len() as u64 + 1;
        entry.prev_hash = entries
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.into());
        entry.seal_and_sign(None);
        entries.push(entry);
        atomic_write_bytes(&cache_path, &serde_json::to_vec_pretty(&entries)?)?;
        Ok(())
    }

    pub fn load_local_activity(&self) -> Vec<ActivityEntry> {
        let cache_path = self.activity_cache_path();
        fs::read_to_string(cache_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    /// Combine `activity.jsonl` from the repo (if present), branch-scoped local cache,
    /// and Git commit history STRICTLY for the active branch so Undo can never target
    /// commits belonging to another branch.
    pub fn load_combined_activity(&self) -> Vec<ActivityEntry> {
        let branch_commits = self.git.list_git_history(60);
        let branch_oids: std::collections::BTreeSet<String> =
            branch_commits.iter().map(|c| c.oid.clone()).collect();

        let mut entries = Vec::new();
        let mut seen_oids = std::collections::BTreeSet::new();

        let repo_log = self.config.repo_path.join("activity.jsonl");
        if let Ok(raw) = fs::read_to_string(repo_log) {
            for line in raw.lines() {
                if let Ok(ev) = serde_json::from_str::<ActivityEntry>(line) {
                    if branch_oids.contains(&ev.commit_oid) && seen_oids.insert(ev.commit_oid.clone())
                    {
                        entries.push(ev);
                    }
                }
            }
        }
        for ev in self.load_local_activity() {
            if branch_oids.contains(&ev.commit_oid) && seen_oids.insert(ev.commit_oid.clone()) {
                entries.push(ev);
            }
        }
        let mut seq = entries.len() as u64;
        for c in branch_commits {
            if !seen_oids.insert(c.oid.clone()) {
                continue;
            }
            seq += 1;
            entries.push(ActivityEntry {
                schema_version: ACTIVITY_SCHEMA_VERSION,
                seq,
                action_id: format!("GIT-{}", c.short_oid),
                action_kind: ActionKind::PostModel,
                author: c.author,
                utc_timestamp: c.utc_timestamp,
                summary: c.subject.clone(),
                comment: c.subject,
                models: vec!["Git".into()],
                affected_paths: c.files,
                commit_oid: c.oid,
                approval_status: ApprovalStatus::Direct,
                backup_filename: None,
                reverted_action_id: None,
                prev_hash: GENESIS_HASH.into(),
                entry_hash: String::new(),
                server_sig_b64: None,
            });
        }
        entries
    }

    pub fn remove_offline_queue_item(&self, id: &str) -> Result<(), SyncError> {
        let mut queue = self.load_offline_queue()?;
        queue.retain(|q| q.id != id);
        atomic_write_bytes(&self.offline_queue_path(), &serde_json::to_vec_pretty(&queue)?)?;
        Ok(())
    }

    pub fn list_backups(&self, query: Option<&str>) -> Result<Vec<meigit_domain::vault::BackupManifest>, SyncError> {
        Ok(self.vault.list_backups(query)?)
    }

    pub fn restore_backup(&self, zip_filename: &str) -> Result<Option<String>, SyncError> {
        let pre = self.vault.restore_backup(
            zip_filename,
            &self.config.repo_path,
            true,
            &self.config.member_name,
        )?;
        Ok(pre.map(|m| m.zip_filename))
    }

    pub fn vault_dir(&self) -> &Path {
        self.vault.vault_dir()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use tempfile::tempdir;

    #[test]
    fn full_selective_post_and_crash_recovery_flow() {
        let bare = tempdir().unwrap();
        let work = tempdir().unwrap();
        let app_data = tempdir().unwrap();

        Command::new("git")
            .args(["init", "--bare", "-b", "main"])
            .current_dir(bare.path())
            .output()
            .unwrap();
        let git = GitClient::clone_repo(
            &format!("file://{}", bare.path().display()),
            work.path(),
            "main",
            None,
        )
        .unwrap();
        git.set_identity("Minh", "minh@example.com").unwrap();

        // Seed initial repo state.
        fs::create_dir_all(work.path().join("Models/Combat")).unwrap();
        fs::create_dir_all(work.path().join("Models/Inventory")).unwrap();
        fs::write(work.path().join("Models/Combat/ai.rs"), "pub fn tick() {}\n").unwrap();
        fs::write(work.path().join("Models/Inventory/bag.rs"), "pub fn size() {}\n").unwrap();
        git.commit_selected(
            &["Models/Combat/ai.rs".into(), "Models/Inventory/bag.rs".into()],
            "seed",
            "seed-0",
        )
        .unwrap();
        git.push_fast_forward(None).unwrap();

        let paths = AppPaths {
            config_dir: app_data.path().join("cfg"),
            data_dir: app_data.path().join("data"),
            default_vault_dir: app_data.path().join("backups"),
            log_dir: app_data.path().join("logs"),
            secret_vault_file: app_data.path().join("cfg/secrets.enc.json"),
        };
        let cfg = ClientConfig {
            project_id: "proj-test".into(),
            project_name: "Test".into(),
            server_url: "http://127.0.0.1:8787".into(),
            git_remote_url: format!("file://{}", bare.path().display()),
            repo_path: work.path().to_path_buf(),
            vault_path: paths.default_vault_dir.clone(),
            branch: "main".into(),
            member_name: "Minh".into(),
            role: Role::Collaborator,
            owner_pubkey_b64: String::new(),
            server_pubkey_b64: String::new(),
            key_epoch: 1,
            max_seen_rules_version: 1,
            ai_config: AiConfig::default(),
        };
        let engine = SyncEngine::open(paths, cfg).unwrap();

        // Modify both Combat and Inventory; post ONLY Combat.
        fs::write(work.path().join("Models/Combat/ai.rs"), "pub fn tick() { 1 }\n").unwrap();
        fs::write(work.path().join("Models/Inventory/bag.rs"), "pub fn size() { 2 }\n").unwrap();

        let out = engine
            .post_selected(&["Combat".into()], "Improve dodge timing", None, None)
            .unwrap();
        assert!(!out.commit_oid.is_empty());

        // Inventory edit must remain local and uncommitted!
        let remaining = engine.scan_models().unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].name, "Inventory");

        // Simulate a corrupted mid-operation file before remote push -> startup recovery
        // restores the user's exact pre-post working file (`pub fn tick() { 1 }\n`) from backup.
        fs::write(work.path().join("Models/Combat/ai.rs"), "CORRUPTED MID WRITE").unwrap();
        let mut crashed = OperationJournal::new(
            "crash-1",
            JournalOpKind::SelectivePost,
            Utc::now().to_rfc3339(),
            &["backup", "push"],
        );
        crashed.backup_filename = Some(out.backup_filename.clone());
        crashed.committed_remote = false;
        engine.persist_journal(&crashed).unwrap();

        let msg = engine.recover_if_needed().unwrap();
        assert!(msg.is_some());
        assert!(!engine.has_pending_recovery());
        assert_eq!(
            fs::read_to_string(work.path().join("Models/Combat/ai.rs")).unwrap(),
            "pub fn tick() { 1 }\n"
        );
    }
}
