use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use meigit_ai::{AiConfig, AiProviderKind};
use meigit_domain::activity::{export_csv, export_printable_html, ActivityEntry};
use meigit_domain::deps::DependencyNote;
use meigit_domain::errors::{lookup_error, ERROR_CATALOG, JARGON_GLOSSARY};
use meigit_domain::github::{DeviceFlowPoll, DeviceFlowStart, GitHubUser, ProjectSummary};
use meigit_domain::models::{HealthCheckItem, ModelGroup, PostPreview, Role, StatusTone};
use meigit_domain::path::sanitize_filename_token;
use meigit_domain::rules::{generate_owner_keypair_b64, SyncRulesFile};
use meigit_domain::vault::BackupManifest;
use meigit_git::{BranchSyncStatus, GitClient, RemoteChangedFile, SavePointInfo};
use meigit_platform::{
    open_folder, open_secret_store, pick_folder, AppPaths, DebouncedWatcher,
    EncryptedFileSecretStore, SecretStore,
};
use meigit_sync::{ClientConfig, PostOutcome, PullOutcome, QueuedPost, RepoTreeEntry, SyncEngine};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, State};

mod ssh_workspace;
use ssh_workspace::{
    SshActivityEntry, SshBackupEntry, SshBlameLine, SshBranchesInfo, SshCommandResult,
    SshCommitComment, SshCommitDetail, SshCommitEntry, SshEnvPair, SshFileWithMtime,
    SshIssueEntry, SshMemberLogin, SshPresenceEntry, SshProcessEntry, SshProfile,
    SshProjectEntry, SshProjectRules, SshRichCommit, SshSearchHit, SshServerMetrics,
    SshStashEntry, SshStatusFile, SshSyncRunResult, SshTagEntry, SshWriteResult,
};

struct AppState {
    paths: AppPaths,
    engine: Mutex<Option<SyncEngine>>,
    last_recovery_msg: Mutex<Option<String>>,
    gh_session: Mutex<Option<(String, GitHubUser)>>,
    watcher_stop: Mutex<Option<Arc<AtomicBool>>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct BootstrapPayload {
    configured: bool,
    os: String,
    default_vault_dir: String,
    workspace_dir: String,
    recovery_message: Option<String>,
    config: Option<ClientConfig>,
    github_user: Option<GitHubUser>,
}

#[derive(Debug, Serialize)]
struct OpenedProjectPayload {
    project_folder: String,
    repo_path: String,
    vault_path: String,
    active_branch: String,
    remote_status: BranchSyncStatus,
    remote_files: Vec<RemoteChangedFile>,
    rules: SyncRulesFile,
    ai_config: AiConfig,
    offline_queue: Vec<QueuedPost>,
    savepoints: Vec<SavePointInfo>,
    models: Vec<ModelGroup>,
    activity: Vec<ActivityEntry>,
    backups: Vec<BackupManifest>,
    recovery_message: Option<String>,
}

#[derive(Debug, Serialize)]
struct LocalStorageItem {
    folder_name: String,
    full_path: String,
    repo_bytes: u64,
    backups_bytes: u64,
    total_bytes: u64,
    backup_count: usize,
}

#[derive(Debug, Serialize)]
struct LocalStorageOverview {
    workspace_dir: String,
    app_data_bytes: u64,
    total_bytes: u64,
    items: Vec<LocalStorageItem>,
}

fn dir_size_bytes(path: &std::path::Path) -> (u64, usize) {
    let mut total = 0u64;
    let mut count = 0usize;
    let Ok(entries) = fs::read_dir(path) else {
        return (0, 0);
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.is_file() {
                total = total.saturating_add(meta.len());
                count += 1;
            } else if meta.is_dir() && !meta.file_type().is_symlink() {
                let (sub, sc) = dir_size_bytes(&p);
                total = total.saturating_add(sub);
                count += sc;
            }
        }
    }
    (total, count)
}

fn validate_child_folder_name(name: &str) -> Result<String, String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name == "_app_data"
        || name.contains('/')
        || name.contains('\\')
    {
        return Err("Tên thư mục không hợp lệ.".into());
    }
    Ok(name.to_string())
}

/// Single master folder holding EVERYTHING for MeiGit (app data, logs, config,
/// encrypted session, every cloned project, and every backup zip):
/// `<HOME>/MeiGitProjects/`
///   ├── `_app_data/` (`config/`, `data/`, `logs/`)
///   └── `<owner>__<repo>/` (`repo/`, `backups/`)
fn master_workspace_dir() -> PathBuf {
    let base = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("MeiGitProjects")
}

fn unified_app_paths() -> AppPaths {
    let app_root = master_workspace_dir().join("_app_data");
    let config_dir = app_root.join("config");
    let data_dir = app_root.join("data");
    AppPaths {
        default_vault_dir: app_root.join("backups"),
        log_dir: app_root.join("logs"),
        secret_vault_file: config_dir.join("secrets.enc.json"),
        config_dir,
        data_dir,
    }
}

fn github_auth_header(token: &str) -> String {
    let encoded = B64.encode(format!("x-access-token:{token}"));
    format!("Authorization: Basic {encoded}")
}

/// Open the OS keychain if a real daemon is active; otherwise use an encrypted
/// local session store (`secrets.enc.json` mode `0600`) backed by a random local
/// key file (`session.key` mode `0600`) so users stay logged in across restarts
/// on minimal Linux desktops without a running Secret Service daemon.
fn open_app_secret_store(paths: &AppPaths) -> Result<Box<dyn SecretStore>, String> {
    if let Ok(store) = open_secret_store(paths.secret_vault_file.clone(), None) {
        return Ok(store);
    }
    let key_file = paths.config_dir.join("session.key");
    let key_str = if key_file.exists() {
        fs::read_to_string(&key_file).map_err(|e| e.to_string())?
    } else {
        let generated = format!(
            "{}{}",
            meigit_domain::invite::generate_invite_secret_hex(),
            meigit_domain::invite::generate_invite_secret_hex()
        );
        meigit_platform::atomic_write_bytes(&key_file, generated.as_bytes())
            .map_err(|e| e.to_string())?;
        let _ = meigit_platform::set_restrictive_permissions(&key_file);
        generated
    };
    let store = EncryptedFileSecretStore::new(paths.secret_vault_file.clone(), key_str.trim())
        .map_err(|e| e.to_string())?;
    Ok(Box::new(store))
}

fn load_saved_github_session(paths: &AppPaths) -> Option<(String, GitHubUser)> {
    let store = open_app_secret_store(paths).ok()?;
    let token = store.get("meigit", "github_access_token").ok()?;
    let user_json = store.get("meigit", "github_user_json").ok()?;
    let user: GitHubUser = serde_json::from_str(&user_json).ok()?;
    Some((token, user))
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct RememberedProjectFolders {
    last_branch: Option<String>,
    default_folder: Option<String>,
    branches: std::collections::BTreeMap<String, String>,
}

fn remembered_folders_path(paths: &AppPaths) -> PathBuf {
    paths.config_dir.join("project-folders.json")
}

fn load_remembered_folders(
    paths: &AppPaths,
) -> std::collections::BTreeMap<String, RememberedProjectFolders> {
    let p = remembered_folders_path(paths);
    fs::read_to_string(p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_remembered_folder(paths: &AppPaths, full_name: &str, branch: &str, folder: &str) {
    let mut map = load_remembered_folders(paths);
    let entry = map.entry(full_name.to_string()).or_default();
    entry.last_branch = Some(branch.to_string());
    entry.default_folder = Some(folder.to_string());
    entry
        .branches
        .insert(branch.to_string(), folder.to_string());
    if let Ok(bytes) = serde_json::to_vec_pretty(&map) {
        let _ = meigit_platform::atomic_write_bytes(&remembered_folders_path(paths), &bytes);
    }
}

#[tauri::command]
fn get_remembered_project_folders(
    state: State<'_, AppState>,
) -> std::collections::BTreeMap<String, RememberedProjectFolders> {
    load_remembered_folders(&state.paths)
}

#[derive(Debug, Serialize)]
struct CatalogView {
    errors: Vec<serde_json::Value>,
    glossary: Vec<(String, String)>,
}

fn load_saved_engine(paths: &AppPaths) -> (Option<SyncEngine>, Option<String>) {
    let cfg_path = SyncEngine::config_path(paths);
    if !cfg_path.exists() {
        return (None, None);
    }
    let Ok(raw) = fs::read_to_string(cfg_path) else {
        return (None, None);
    };
    let Ok(cfg) = serde_json::from_str::<ClientConfig>(&raw) else {
        return (None, None);
    };
    match SyncEngine::open(paths.clone(), cfg) {
        Ok(engine) => {
            let recovery = engine.recover_if_needed().ok().flatten();
            (Some(engine), recovery)
        }
        Err(_) => (None, None),
    }
}

#[tauri::command]
fn get_bootstrap(state: State<'_, AppState>) -> BootstrapPayload {
    let configured = state.engine.lock().map(|g| g.is_some()).unwrap_or(false);
    let recovery = state.last_recovery_msg.lock().ok().and_then(|mut g| g.take());
    let config = fs::read_to_string(SyncEngine::config_path(&state.paths))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());
    let github_user = state
        .gh_session
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|(_, u)| u.clone()));
    BootstrapPayload {
        configured,
        os: meigit_platform::current_os_name().to_string(),
        default_vault_dir: state.paths.default_vault_dir.to_string_lossy().to_string(),
        workspace_dir: master_workspace_dir().to_string_lossy().to_string(),
        recovery_message: recovery,
        config,
        github_user,
    }
}

#[tauri::command]
fn get_catalog() -> CatalogView {
    let errors = ERROR_CATALOG
        .iter()
        .map(|e| serde_json::to_value(e).unwrap_or_default())
        .collect();
    let glossary = JARGON_GLOSSARY
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    CatalogView { errors, glossary }
}

const DEFAULT_GITHUB_CLIENT_ID: &str = "";

fn resolve_github_client_id() -> String {
    std::env::var("MEIGIT_GITHUB_CLIENT_ID")
        .or_else(|_| std::env::var("GITHUB_CLIENT_ID"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_GITHUB_CLIENT_ID.to_string())
}

fn append_auth_log(paths: &AppPaths, msg: &str) {
    use std::io::Write;
    let _ = fs::create_dir_all(&paths.log_dir);
    let log_file = paths.log_dir.join("auth.log");
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_file)
    {
        let _ = writeln!(f, "{msg}");
    }
}

#[tauri::command]
async fn github_login_start(state: State<'_, AppState>) -> Result<DeviceFlowStart, String> {
    let client_id = resolve_github_client_id();
    let paths = state.paths.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let res = SyncEngine::github_direct_start(&client_id).map_err(|e| e.to_string());
        append_auth_log(
            &paths,
            &format!("start: {}", if res.is_ok() { "ok" } else { "err" }),
        );
        res
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn github_login_poll(
    state: State<'_, AppState>,
    device_code: String,
) -> Result<DeviceFlowPoll, String> {
    let client_id = resolve_github_client_id();
    let paths = state.paths.clone();
    let poll = tauri::async_runtime::spawn_blocking(move || {
        SyncEngine::github_direct_poll(&client_id, &device_code).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;

    match poll {
        DeviceFlowPoll::Pending => append_auth_log(&paths, "poll: pending"),
        DeviceFlowPoll::SlowDown => append_auth_log(&paths, "poll: slow_down"),
        DeviceFlowPoll::Expired => append_auth_log(&paths, "poll: expired"),
        DeviceFlowPoll::Denied => append_auth_log(&paths, "poll: denied"),
        DeviceFlowPoll::Authorized {
            ref device_token,
            ref user,
            ..
        } => {
            append_auth_log(&paths, &format!("poll: authorized user=@{}", user.login));
            if let Ok(mut guard) = state.gh_session.lock() {
                *guard = Some((device_token.clone(), user.clone()));
            }
            if let Ok(store) = open_app_secret_store(&state.paths) {
                let _ = store.set("meigit", "github_access_token", device_token);
                if let Ok(json) = serde_json::to_string(user) {
                    let _ = store.set("meigit", "github_user_json", &json);
                }
            }
        }
    }
    Ok(poll)
}

#[tauri::command]
async fn login_github_with_token(
    state: State<'_, AppState>,
    token: String,
) -> Result<GitHubUser, String> {
    let trimmed = token.trim().to_string();
    if trimmed.is_empty() {
        return Err("Vui lòng dán GitHub Token.".to_string());
    }
    let verify_token = trimmed.clone();
    let user = tauri::async_runtime::spawn_blocking(move || {
        SyncEngine::github_login_with_token(&verify_token).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;

    append_auth_log(&state.paths, &format!("pat: authorized user=@{}", user.login));
    if let Ok(mut guard) = state.gh_session.lock() {
        *guard = Some((trimmed.clone(), user.clone()));
    }
    if let Ok(store) = open_app_secret_store(&state.paths) {
        let _ = store.set("meigit", "github_access_token", &trimmed);
        if let Ok(json) = serde_json::to_string(&user) {
            let _ = store.set("meigit", "github_user_json", &json);
        }
    }
    Ok(user)
}

fn ssh_profile_path(paths: &AppPaths) -> PathBuf {
    paths.config_dir.join("ssh-profile.json")
}

#[tauri::command]
fn get_ssh_profile(state: State<'_, AppState>) -> Option<SshProfile> {
    ssh_workspace::load_ssh_profile(&ssh_profile_path(&state.paths))
}

#[tauri::command]
async fn ssh_connect_and_list(
    state: State<'_, AppState>,
    profile: SshProfile,
    record_login: Option<bool>,
) -> Result<Vec<SshProjectEntry>, String> {
    let should_record = record_login.unwrap_or(true);
    let mut p_clone = profile.clone();
    if p_clone.password.as_deref().unwrap_or("").is_empty() {
        if let Ok(store) = open_app_secret_store(&state.paths) {
            if let Ok(saved) = store.get("meigit", "ssh_password") {
                if !saved.is_empty() {
                    p_clone.password = Some(saved);
                }
            }
        }
    }
    let p_run = p_clone.clone();
    let entries = tauri::async_runtime::spawn_blocking(move || {
        let list = ssh_workspace::ssh_list_projects(&p_run)?;
        if should_record {
            let _ = ssh_workspace::record_member_login(&p_run);
        }
        Ok::<_, String>(list)
    })
    .await
    .map_err(|e| e.to_string())??;
    if should_record {
        let _ = ssh_workspace::save_ssh_profile(&ssh_profile_path(&state.paths), &profile);
        if profile.remember {
            if let Some(ref pw) = p_clone.password {
                if !pw.is_empty() {
                    if let Ok(store) = open_app_secret_store(&state.paths) {
                        let _ = store.set("meigit", "ssh_password", pw);
                    }
                }
            }
        } else if let Ok(store) = open_app_secret_store(&state.paths) {
            let _ = store.delete("meigit", "ssh_password");
        }
    }
    Ok(entries)
}

#[tauri::command]
fn logout_ssh(state: State<'_, AppState>) -> Result<(), String> {
    if let Ok(store) = open_app_secret_store(&state.paths) {
        let _ = store.delete("meigit", "ssh_password");
    }
    if let Some(mut p) = ssh_workspace::load_ssh_profile(&ssh_profile_path(&state.paths)) {
        p.remember = false;
        let _ = ssh_workspace::save_ssh_profile(&ssh_profile_path(&state.paths), &p);
    }
    Ok(())
}

fn with_saved_ssh_password(paths: &AppPaths, mut profile: SshProfile) -> SshProfile {
    if profile.password.as_deref().unwrap_or("").is_empty() {
        if let Ok(store) = open_app_secret_store(paths) {
            if let Ok(saved) = store.get("meigit", "ssh_password") {
                if !saved.is_empty() {
                    profile.password = Some(saved);
                }
            }
        }
    }
    profile
}

#[tauri::command]
async fn ssh_list_files(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
) -> Result<Vec<String>, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_list_files(&profile, &project_path)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_read_file(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    rel_path: String,
) -> Result<String, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_read_file(&profile, &project_path, &rel_path)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_write_file(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    rel_path: String,
    content: String,
) -> Result<(), String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_write_file(&profile, &project_path, &rel_path, &content)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_git_status(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
) -> Result<Vec<SshStatusFile>, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_git_status(&profile, &project_path)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_git_log(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
) -> Result<Vec<SshCommitEntry>, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_git_log(&profile, &project_path)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_run_command(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    command: String,
) -> Result<SshCommandResult, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_run_command(&profile, &project_path, &command)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_git_diff(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    rel_path: String,
) -> Result<String, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_git_diff(&profile, &project_path, &rel_path)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_backup_list(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
) -> Result<Vec<SshBackupEntry>, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_backup_list(&profile, &project_path)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_backup_create(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    label: Option<String>,
) -> Result<String, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_backup_create(&profile, &project_path, label.as_deref())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_backup_restore(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    archive_name: String,
) -> Result<(), String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_backup_restore(&profile, &project_path, &archive_name)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_activity_list(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
) -> Result<Vec<SshActivityEntry>, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_activity_list(&profile, &project_path)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_read_file_with_mtime(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    rel_path: String,
) -> Result<SshFileWithMtime, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_read_file_with_mtime(&profile, &project_path, &rel_path)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_write_file_checked(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    rel_path: String,
    content: String,
    expected_mtime: Option<String>,
    force: bool,
) -> Result<SshWriteResult, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_write_file_checked(
            &profile,
            &project_path,
            &rel_path,
            &content,
            expected_mtime.as_deref(),
            force,
        )
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_mkdir(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    rel_path: String,
) -> Result<(), String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_mkdir(&profile, &project_path, &rel_path)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_rename(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    old_rel: String,
    new_rel: String,
) -> Result<(), String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_rename(&profile, &project_path, &old_rel, &new_rel)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_delete(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    rel_path: String,
) -> Result<(), String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_delete(&profile, &project_path, &rel_path)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_copy(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    src_rel: String,
    dst_rel: String,
) -> Result<(), String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_copy(&profile, &project_path, &src_rel, &dst_rel)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_search(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    query: String,
) -> Result<Vec<SshSearchHit>, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_search(&profile, &project_path, &query)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_backup_files(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    archive_name: String,
) -> Result<Vec<String>, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_backup_files(&profile, &project_path, &archive_name)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_backup_restore_file(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    archive_name: String,
    rel_path: String,
) -> Result<(), String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_backup_restore_file(&profile, &project_path, &archive_name, &rel_path)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_presence_ping(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    active_file: Option<String>,
) -> Result<Vec<SshPresenceEntry>, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_presence_ping(&profile, &project_path, active_file.as_deref())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_list_processes(
    state: State<'_, AppState>,
    profile: SshProfile,
) -> Result<Vec<SshProcessEntry>, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || ssh_workspace::ssh_list_processes(&profile))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_stop_process(
    state: State<'_, AppState>,
    profile: SshProfile,
    pid: u32,
) -> Result<(), String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || ssh_workspace::ssh_stop_process(&profile, pid))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_start_process(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    command: String,
) -> Result<u32, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_start_process(&profile, &project_path, &command)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_server_metrics(
    state: State<'_, AppState>,
    profile: SshProfile,
) -> Result<SshServerMetrics, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || ssh_workspace::ssh_server_metrics(&profile))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_list_member_logins(
    state: State<'_, AppState>,
    profile: SshProfile,
) -> Result<Vec<SshMemberLogin>, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || ssh_workspace::ssh_list_member_logins(&profile))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_history_all(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_paths: Vec<String>,
) -> Result<Vec<SshActivityEntry>, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_history_all(&profile, &project_paths)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_git_init(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
) -> Result<(), String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_git_init(&profile, &project_path)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_git_commit_all(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    message: String,
) -> Result<String, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_git_commit_all(&profile, &project_path, &message)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_git_history_rich(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    limit: Option<usize>,
) -> Result<Vec<SshRichCommit>, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_git_history_rich(&profile, &project_path, limit.unwrap_or(60))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_git_file_history(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    rel_path: String,
) -> Result<Vec<SshRichCommit>, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_git_file_history(&profile, &project_path, &rel_path)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_git_commit_detail(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    oid: String,
) -> Result<SshCommitDetail, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_git_commit_detail(&profile, &project_path, &oid)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_git_revert_commit(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    oid: String,
) -> Result<(), String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_git_revert_commit(&profile, &project_path, &oid)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_git_restore_file_at(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    oid: String,
    rel_path: String,
) -> Result<(), String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_git_restore_file_at(&profile, &project_path, &oid, &rel_path)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_git_branches(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
) -> Result<SshBranchesInfo, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_git_branches(&profile, &project_path)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_git_create_branch(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    name: String,
) -> Result<(), String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_git_create_branch(&profile, &project_path, &name)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_git_checkout_branch(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    name: String,
) -> Result<(), String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_git_checkout_branch(&profile, &project_path, &name)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_git_delete_branch(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    name: String,
) -> Result<(), String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_git_delete_branch(&profile, &project_path, &name)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_git_merge_branch(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    source_branch: String,
) -> Result<String, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_git_merge_branch(&profile, &project_path, &source_branch)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_git_tags_list(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
) -> Result<Vec<SshTagEntry>, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_git_tags_list(&profile, &project_path)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_git_create_release(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    tag_name: String,
    message: String,
) -> Result<String, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_git_create_release(&profile, &project_path, &tag_name, &message)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_git_stash_list(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
) -> Result<Vec<SshStashEntry>, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_git_stash_list(&profile, &project_path)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_git_stash_save(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    message: String,
) -> Result<(), String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_git_stash_save(&profile, &project_path, &message)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_git_stash_pop(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    stash_ref: String,
) -> Result<(), String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_git_stash_pop(&profile, &project_path, &stash_ref)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_git_blame(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    rel_path: String,
) -> Result<Vec<SshBlameLine>, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_git_blame(&profile, &project_path, &rel_path)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_issues_list(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
) -> Result<Vec<SshIssueEntry>, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_issues_list(&profile, &project_path)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_issue_create(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    title: String,
    body: String,
    label: String,
    assignee: String,
) -> Result<SshIssueEntry, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_issue_create(&profile, &project_path, &title, &body, &label, &assignee)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_issue_update_status(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    id: u64,
    status: String,
) -> Result<(), String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_issue_update_status(&profile, &project_path, id, &status)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_issue_comment(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    id: u64,
    body: String,
) -> Result<(), String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_issue_comment(&profile, &project_path, id, &body)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_commit_comments_list(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    oid: String,
) -> Result<Vec<SshCommitComment>, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_commit_comments_list(&profile, &project_path, &oid)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_commit_comment_add(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    oid: String,
    body: String,
) -> Result<(), String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_commit_comment_add(&profile, &project_path, &oid, &body)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_rules_get(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
) -> Result<SshProjectRules, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_rules_get(&profile, &project_path)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_rules_save(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    rules: SshProjectRules,
) -> Result<(), String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_rules_save(&profile, &project_path, &rules)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_webhook_test(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    webhook_url: String,
) -> Result<(), String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_webhook_test(&profile, &project_path, &webhook_url)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_env_read(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
) -> Result<Vec<SshEnvPair>, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_env_read(&profile, &project_path)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_env_save(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    pairs: Vec<SshEnvPair>,
) -> Result<(), String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_env_save(&profile, &project_path, &pairs)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_download_file(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    rel_path: String,
) -> Result<String, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_download_file(&profile, &project_path, &rel_path)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_upload_file_b64(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    target_dir: String,
    file_name: String,
    content_b64: String,
) -> Result<String, String> {
    let bytes = B64.decode(content_b64.trim()).map_err(|e| format!("Lỗi base64: {e}"))?;
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_upload_file_bytes(&profile, &project_path, &target_dir, &file_name, &bytes)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ssh_sync_and_run_local(
    state: State<'_, AppState>,
    profile: SshProfile,
    project_path: String,
    run_cmd: String,
    target_dir: Option<String>,
) -> Result<SshSyncRunResult, String> {
    let profile = with_saved_ssh_password(&state.paths, profile);
    tauri::async_runtime::spawn_blocking(move || {
        ssh_workspace::ssh_sync_and_run_local(&profile, &project_path, &run_cmd, target_dir.as_deref())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn logout_github(state: State<'_, AppState>) -> Result<(), String> {
    if let Ok(mut guard) = state.gh_session.lock() {
        *guard = None;
    }
    if let Ok(store) = open_app_secret_store(&state.paths) {
        let _ = store.delete("meigit", "github_access_token");
        let _ = store.delete("meigit", "github_user_json");
    }
    Ok(())
}

#[tauri::command]
async fn list_github_projects(state: State<'_, AppState>) -> Result<Vec<ProjectSummary>, String> {
    let (token, login) = state
        .gh_session
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|(t, u)| (t.clone(), u.login.clone())))
        .or_else(|| load_saved_github_session(&state.paths).map(|(t, u)| (t, u.login)))
        .ok_or_else(|| "Chưa đăng nhập GitHub.".to_string())?;
    let remembered = load_remembered_folders(&state.paths);
    let mut list = tauri::async_runtime::spawn_blocking(move || {
        SyncEngine::list_github_direct_projects(&token, &login).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;
    for proj in &mut list {
        if let Some(mem) = remembered.get(&proj.full_name) {
            let candidate = mem
                .branches
                .get(&proj.default_branch)
                .or(mem.default_folder.as_ref());
            if let Some(p) = candidate {
                if PathBuf::from(p).join(".git").exists() {
                    proj.local_path = Some(p.clone());
                }
            }
        }
    }
    Ok(list)
}

#[tauri::command]
async fn list_repo_branches(
    state: State<'_, AppState>,
    full_name: String,
) -> Result<Vec<String>, String> {
    let (token, _) = state
        .gh_session
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .or_else(|| load_saved_github_session(&state.paths))
        .ok_or_else(|| "Chưa đăng nhập GitHub.".to_string())?;
    tauri::async_runtime::spawn_blocking(move || {
        SyncEngine::list_github_direct_branches(&token, &full_name).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn pick_project_folder(title: Option<String>) -> Result<Option<String>, String> {
    let dialog_title = title.unwrap_or_else(|| "Chọn thư mục dự án trên máy".into());
    tauri::async_runtime::spawn_blocking(move || {
        pick_folder(&dialog_title)
            .map(|opt| opt.map(|p| p.to_string_lossy().to_string()))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

fn start_repo_watcher(app: AppHandle, state: &AppState, repo_path: PathBuf) {
    if let Ok(mut guard) = state.watcher_stop.lock() {
        if let Some(prev) = guard.take() {
            prev.store(true, Ordering::Relaxed);
        }
        let stop = Arc::new(AtomicBool::new(false));
        *guard = Some(stop.clone());
        std::thread::spawn(move || {
            let Ok(mut watcher) = DebouncedWatcher::watch_dir(&repo_path, 450) else {
                return;
            };
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(250));
                if !watcher.try_drain_changed().is_empty() {
                    let _ = app.emit("meigit://files-changed", ());
                }
            }
        });
    }
}

#[tauri::command]
async fn open_github_project(
    app: AppHandle,
    state: State<'_, AppState>,
    project: ProjectSummary,
    branch: Option<String>,
    local_repo_path: Option<String>,
    force_clone: Option<bool>,
) -> Result<OpenedProjectPayload, String> {
    let (token, user) = state
        .gh_session
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .or_else(|| load_saved_github_session(&state.paths))
        .ok_or_else(|| "Chưa đăng nhập GitHub.".to_string())?;

    let target_branch = branch
        .map(|b| b.trim().to_string())
        .filter(|b| !b.is_empty())
        .unwrap_or_else(|| project.default_branch.clone());
    let active_branch_ret = target_branch.clone();

    let paths = state.paths.clone();
    let workspace = master_workspace_dir();
    let folder_name = format!(
        "{}__{}",
        sanitize_filename_token(&project.owner_login, 32),
        sanitize_filename_token(&project.name, 48)
    );
    let project_dir = workspace.join(folder_name);
    let explicit_custom = local_repo_path
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .map(PathBuf::from);
    let remembered_for_project = if explicit_custom.is_none() && !force_clone.unwrap_or(false) {
        let map = load_remembered_folders(&paths);
        map.get(&project.full_name).and_then(|m| {
            m.branches
                .get(&target_branch)
                .or(m.default_folder.as_ref())
                .map(PathBuf::from)
                .filter(|p| p.join(".git").exists())
        })
    } else {
        None
    };
    let custom_repo = explicit_custom.or(remembered_for_project);
    let is_custom = custom_repo.is_some();
    let repo_path = custom_repo.unwrap_or_else(|| project_dir.join("repo"));
    let vault_path = project_dir.join("backups");
    let repo_path_ret = repo_path.to_string_lossy().to_string();
    let vault_path_ret = vault_path.to_string_lossy().to_string();
    let full_name_for_save = project.full_name.clone();
    let branch_for_save = target_branch.clone();
    let paths_for_save = state.paths.clone();

    let (
        engine,
        recovery_message,
        models,
        activity,
        backups,
        remote_status,
        remote_files,
        rules,
        ai_config,
        offline_queue,
        savepoints,
        watch_path,
    ) = tauri::async_runtime::spawn_blocking(move || -> Result<_, String> {
            fs::create_dir_all(&workspace).map_err(|e| e.to_string())?;
            fs::create_dir_all(&vault_path).map_err(|e| e.to_string())?;

            let auth = github_auth_header(&token);
            if is_custom {
                if !repo_path.is_dir() {
                    return Err("Thư mục đã chọn không tồn tại.".into());
                }
                if !repo_path.join(".git").exists() {
                    return Err(
                        "Thư mục đã chọn chưa phải là repo Git (.git). Hãy chọn đúng thư mục dự án hoặc dùng nút Clone từ GitHub."
                            .into(),
                    );
                }
                let git = GitClient::new(repo_path.clone(), &target_branch);
                let email = format!("{}@users.noreply.github.com", user.login);
                let _ = git.set_identity(&user.display_name, &email);
                git.switch_branch(&target_branch, Some(&auth))
                    .map_err(|e| format!("Không thể chuyển sang nhánh '{target_branch}': {e}"))?;
            } else if !repo_path.join(".git").exists() {
                if repo_path.exists() {
                    let _ = fs::remove_dir_all(&repo_path);
                }
                let git = GitClient::clone_repo(
                    &project.clone_url,
                    &repo_path,
                    &target_branch,
                    Some(&auth),
                )
                .map_err(|e| e.to_string())?;
                let email = format!("{}@users.noreply.github.com", user.login);
                let _ = git.set_identity(&user.display_name, &email);
            } else {
                let git = GitClient::new(repo_path.clone(), &target_branch);
                let email = format!("{}@users.noreply.github.com", user.login);
                let _ = git.set_identity(&user.display_name, &email);
                git.switch_branch(&target_branch, Some(&auth))
                    .map_err(|e| format!("Không thể chuyển sang nhánh '{target_branch}': {e}"))?;
            }

            let cfg = ClientConfig {
                project_id: project.id.clone(),
                project_name: project.name.clone(),
                server_url: String::new(),
                git_remote_url: project.clone_url.clone(),
                repo_path: repo_path.clone(),
                vault_path: vault_path.clone(),
                branch: target_branch.clone(),
                member_name: user.login.clone(),
                role: project.my_role,
                owner_pubkey_b64: String::new(),
                server_pubkey_b64: String::new(),
                key_epoch: 1,
                max_seen_rules_version: 1,
                ai_config: Default::default(),
            };
            let engine = SyncEngine::open(paths, cfg).map_err(|e| e.to_string())?;
            let recovery = engine.recover_if_needed().ok().flatten();
            let _ = engine.save_config();
            let models = engine.scan_models().unwrap_or_default();
            let activity = engine.load_combined_activity();
            let backups = engine.list_backups(None).unwrap_or_default();
            let remote_status = engine.compare_with_remote(Some(&auth));
            let remote_files = engine.list_remote_changed_files();
            let rules = engine
                .get_rules_file()
                .unwrap_or_else(|_| {
                    SyncRulesFile::new_open_project(
                        &project.id,
                        &project.name,
                        &user.login,
                        "2026-12-25T00:00:00Z",
                    )
                });
            let ai_config = engine.ai_config().clone();
            let offline_queue = engine.load_offline_queue().unwrap_or_default();
            let savepoints = engine.list_savepoints();
            let watch_path = engine.repo_path().to_path_buf();
            Ok((
                engine,
                recovery,
                models,
                activity,
                backups,
                remote_status,
                remote_files,
                rules,
                ai_config,
                offline_queue,
                savepoints,
                watch_path,
            ))
        })
        .await
        .map_err(|e| e.to_string())??;

    start_repo_watcher(app, &state, watch_path);
    save_remembered_folder(&paths_for_save, &full_name_for_save, &branch_for_save, &repo_path_ret);

    if let Ok(mut guard) = state.engine.lock() {
        *guard = Some(engine);
    }

    Ok(OpenedProjectPayload {
        project_folder: project_dir.to_string_lossy().to_string(),
        repo_path: repo_path_ret,
        vault_path: vault_path_ret,
        active_branch: active_branch_ret,
        remote_status,
        remote_files,
        rules,
        ai_config,
        offline_queue,
        savepoints,
        models,
        activity,
        backups,
        recovery_message,
    })
}

#[tauri::command]
fn open_workspace_folder() -> Result<(), String> {
    open_folder(&master_workspace_dir()).map_err(|e| e.to_string())
}

#[tauri::command]
fn open_project_folder(repo_path: String) -> Result<(), String> {
    open_folder(&PathBuf::from(repo_path)).map_err(|e| e.to_string())
}

#[tauri::command]
async fn list_local_storage() -> Result<LocalStorageOverview, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let workspace = master_workspace_dir();
        let _ = fs::create_dir_all(&workspace);
        let (app_data_bytes, _) = dir_size_bytes(&workspace.join("_app_data"));
        let mut items = Vec::new();
        let mut total_bytes = app_data_bytes;
        if let Ok(entries) = fs::read_dir(&workspace) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_dir() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                if name == "_app_data" {
                    continue;
                }
                let (repo_bytes, _) = dir_size_bytes(&p.join("repo"));
                let (backups_bytes, backup_count) = dir_size_bytes(&p.join("backups"));
                let item_total = repo_bytes.saturating_add(backups_bytes);
                total_bytes = total_bytes.saturating_add(item_total);
                items.push(LocalStorageItem {
                    folder_name: name,
                    full_path: p.to_string_lossy().to_string(),
                    repo_bytes,
                    backups_bytes,
                    total_bytes: item_total,
                    backup_count,
                });
            }
        }
        items.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes));
        Ok(LocalStorageOverview {
            workspace_dir: workspace.to_string_lossy().to_string(),
            app_data_bytes,
            total_bytes,
            items,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn open_storage_item(folder_name: String) -> Result<(), String> {
    let safe = validate_child_folder_name(&folder_name)?;
    open_folder(&master_workspace_dir().join(safe)).map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_local_backups(folder_name: String) -> Result<(), String> {
    let safe = validate_child_folder_name(&folder_name)?;
    let backups_dir = master_workspace_dir().join(safe).join("backups");
    if backups_dir.exists() {
        fs::remove_dir_all(&backups_dir).map_err(|e| e.to_string())?;
    }
    fs::create_dir_all(&backups_dir).map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
fn delete_local_project(state: State<'_, AppState>, folder_name: String) -> Result<(), String> {
    let safe = validate_child_folder_name(&folder_name)?;
    let target = master_workspace_dir().join(&safe);
    if target.exists() {
        fs::remove_dir_all(&target).map_err(|e| e.to_string())?;
    }
    if let Ok(mut guard) = state.engine.lock() {
        *guard = None;
    }
    Ok(())
}

#[tauri::command]
fn connect_with_invite(
    state: State<'_, AppState>,
    invite_key: String,
    project_folder: String,
) -> Result<ClientConfig, String> {
    let (resp, server_url) =
        SyncEngine::redeem_invite(&invite_key).map_err(|e| format_cmd_error("INVITE_INVALID_OR_EXPIRED", &e.to_string()))?;

    let token = resp
        .get("device_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Server response missing device token".to_string())?;
    let project_id = resp
        .get("project_id")
        .and_then(|v| v.as_str())
        .unwrap_or("proj-main")
        .to_string();
    let project_name = resp
        .get("project_name")
        .and_then(|v| v.as_str())
        .unwrap_or("Private Project")
        .to_string();
    let git_remote_url = resp
        .get("git_remote_url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let member_name = resp
        .pointer("/member/display_name")
        .and_then(|v| v.as_str())
        .unwrap_or("Member")
        .to_string();
    let role = match resp.pointer("/member/role").and_then(|v| v.as_str()) {
        Some("owner") => Role::Owner,
        _ => Role::Collaborator,
    };

    // Store token ONLY in OS keychain (or encrypted fallback vault).
    if let Ok(store) = open_secret_store(state.paths.secret_vault_file.clone(), None) {
        let _ = store.set("meigit", &format!("token:{project_id}"), token);
    }

    let cfg = ClientConfig {
        project_id,
        project_name,
        server_url,
        git_remote_url,
        repo_path: PathBuf::from(project_folder),
        vault_path: state.paths.default_vault_dir.clone(),
        branch: "main".into(),
        member_name,
        role,
        owner_pubkey_b64: resp
            .get("owner_pubkey_b64")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .into(),
        server_pubkey_b64: resp
            .get("server_pubkey_b64")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .into(),
        key_epoch: 1,
        max_seen_rules_version: resp
            .get("rules_version")
            .and_then(|v| v.as_u64())
            .unwrap_or(1),
        ai_config: Default::default(),
    };

    let engine = SyncEngine::open(state.paths.clone(), cfg.clone()).map_err(|e| e.to_string())?;
    engine.save_config().map_err(|e| e.to_string())?;
    if let Ok(mut guard) = state.engine.lock() {
        *guard = Some(engine);
    }
    Ok(cfg)
}

#[tauri::command]
fn scan_models(state: State<'_, AppState>) -> Result<Vec<ModelGroup>, String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    engine.scan_models().map_err(|e| e.to_string())
}

#[tauri::command]
fn compare_with_remote(state: State<'_, AppState>) -> Result<BranchSyncStatus, String> {
    let auth = state
        .gh_session
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|(t, _)| github_auth_header(t)));
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    Ok(engine.compare_with_remote(auth.as_deref()))
}

#[tauri::command]
fn push_unpushed_commits(state: State<'_, AppState>) -> Result<(), String> {
    let auth = state
        .gh_session
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|(t, _)| github_auth_header(t)));
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    engine
        .push_unpushed_commits(auth.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn push_single_commit(state: State<'_, AppState>, commit_oid: String) -> Result<(), String> {
    let auth = state
        .gh_session
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|(t, _)| github_auth_header(t)));
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    engine
        .push_single_commit(&commit_oid, auth.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn merge_remote_updates(state: State<'_, AppState>) -> Result<PullOutcome, String> {
    let auth = state
        .gh_session
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|(t, _)| github_auth_header(t)));
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    engine
        .merge_remote_updates(auth.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn overwrite_remote_owner(state: State<'_, AppState>) -> Result<String, String> {
    let auth = state
        .gh_session
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|(t, _)| github_auth_header(t)));
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    engine
        .overwrite_remote_owner(auth.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn preview_post(state: State<'_, AppState>, models: Vec<String>) -> Result<PostPreview, String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    engine.preview_post(&models).map_err(|e| e.to_string())
}

#[tauri::command]
fn post_selected(
    state: State<'_, AppState>,
    models: Vec<String>,
    comment: String,
) -> Result<PostOutcome, String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    let ai_key = open_app_secret_store(&state.paths)
        .ok()
        .and_then(|s| s.get("meigit", "ai_api_key").ok());
    let auth = state
        .gh_session
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|(t, _)| github_auth_header(t)));
    engine
        .post_selected(&models, &comment, ai_key, auth.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_updates(state: State<'_, AppState>) -> Result<PullOutcome, String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    let auth = state
        .gh_session
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|(t, _)| github_auth_header(t)));
    engine.get_updates(auth.as_deref()).map_err(|e| e.to_string())
}

#[tauri::command]
fn restore_protected_files(state: State<'_, AppState>) -> Result<(usize, Option<String>), String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    engine.restore_protected_files().map_err(|e| e.to_string())
}

#[tauri::command]
fn list_activity(state: State<'_, AppState>) -> Result<Vec<ActivityEntry>, String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    Ok(engine.load_combined_activity())
}

#[tauri::command]
fn post_selected_paths(
    state: State<'_, AppState>,
    paths: Vec<String>,
    comment: String,
) -> Result<PostOutcome, String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    let ai_key = open_app_secret_store(&state.paths)
        .ok()
        .and_then(|s| s.get("meigit", "ai_api_key").ok());
    let auth = state
        .gh_session
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|(t, _)| github_auth_header(t)));
    engine
        .post_selected_paths(&paths, &comment, ai_key, auth.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_file_diff(
    state: State<'_, AppState>,
    path: String,
    is_untracked: bool,
    scope: String,
) -> Result<String, String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    engine
        .get_file_diff(&path, is_untracked, &scope)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_remote_changed_files(state: State<'_, AppState>) -> Result<Vec<RemoteChangedFile>, String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    Ok(engine.list_remote_changed_files())
}

#[tauri::command]
fn get_rules_file(state: State<'_, AppState>) -> Result<SyncRulesFile, String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    engine.get_rules_file().map_err(|e| e.to_string())
}

#[tauri::command]
fn save_rules_file(
    state: State<'_, AppState>,
    rules: SyncRulesFile,
) -> Result<SyncRulesFile, String> {
    let owner_secret = if let Ok(store) = open_app_secret_store(&state.paths) {
        if let Ok(existing) = store.get("meigit", "owner_signing_key_b64") {
            Some(existing)
        } else {
            let (sk, _) = generate_owner_keypair_b64();
            let _ = store.set("meigit", "owner_signing_key_b64", &sk);
            Some(sk)
        }
    } else {
        None
    };
    let mut guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_mut().ok_or_else(|| "Project not connected".to_string())?;
    engine
        .save_rules_file(rules, owner_secret.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_repo_tree(state: State<'_, AppState>) -> Result<Vec<RepoTreeEntry>, String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    Ok(engine.list_repo_tree())
}

#[tauri::command]
fn scan_repo_dependencies(state: State<'_, AppState>) -> Result<Vec<DependencyNote>, String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    Ok(engine.scan_repo_dependencies())
}

#[tauri::command]
fn undo_commit(
    state: State<'_, AppState>,
    commit_oid: String,
    action_id: String,
) -> Result<PostOutcome, String> {
    let auth = state
        .gh_session
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|(t, _)| github_auth_header(t)));
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    engine
        .undo_commit(&commit_oid, &action_id, auth.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn undo_last_pull(state: State<'_, AppState>) -> Result<Option<String>, String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    engine.undo_last_pull().map_err(|e| e.to_string())
}

#[tauri::command]
fn export_activity_file(state: State<'_, AppState>, format: String) -> Result<String, String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    let path = engine
        .export_activity_file(&format)
        .map_err(|e| e.to_string())?;
    if let Some(parent) = path.parent() {
        let _ = open_folder(parent);
    }
    Ok(path.to_string_lossy().to_string())
}

#[tauri::command]
fn list_savepoints(state: State<'_, AppState>) -> Result<Vec<SavePointInfo>, String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    Ok(engine.list_savepoints())
}

#[tauri::command]
fn create_savepoint(
    state: State<'_, AppState>,
    name: String,
    note: String,
) -> Result<SavePointInfo, String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    engine
        .create_savepoint(&name, &note)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn restore_savepoint(state: State<'_, AppState>, name: String) -> Result<String, String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    engine.restore_savepoint(&name).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_offline_queue(state: State<'_, AppState>) -> Result<Vec<QueuedPost>, String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    engine.load_offline_queue().map_err(|e| e.to_string())
}

#[tauri::command]
fn queue_offline_post(
    state: State<'_, AppState>,
    models: Vec<String>,
    comment: String,
) -> Result<QueuedPost, String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    engine
        .queue_offline_post(models, comment)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn remove_offline_queue_item(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    engine
        .remove_offline_queue_item(&id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn resolve_conflict(
    state: State<'_, AppState>,
    mode: String,
    paths: Vec<String>,
) -> Result<(), String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    engine
        .resolve_conflict(&mode, &paths)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn save_ai_settings(
    state: State<'_, AppState>,
    provider: String,
    model: String,
    endpoint_override: Option<String>,
    api_key: Option<String>,
) -> Result<String, String> {
    let parsed_provider = match provider.as_str() {
        "gemini" => AiProviderKind::Gemini,
        "openai" => AiProviderKind::OpenAi,
        "anthropic" => AiProviderKind::Anthropic,
        "local" | "local_open_ai_compatible" => AiProviderKind::LocalOpenAiCompatible,
        _ => AiProviderKind::None,
    };
    {
        let mut guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
        let engine = guard.as_mut().ok_or_else(|| "Project not connected".to_string())?;
        engine
            .set_ai_config(AiConfig {
                provider: parsed_provider,
                model: model.trim().to_string(),
                endpoint_override: endpoint_override
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                max_diff_chars: 12000,
                timeout_secs: 10,
            })
            .map_err(|e| e.to_string())?;
    }
    if let Some(key) = api_key.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        let store = open_app_secret_store(&state.paths)?;
        store
            .set("meigit", "ai_api_key", &key)
            .map_err(|e| e.to_string())?;
        return Ok(store.backend_name().to_string());
    }
    Ok("Đã lưu cấu hình AI".into())
}

#[tauri::command]
fn export_activity_report(state: State<'_, AppState>, format: String) -> Result<String, String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    let entries = engine.load_local_activity();
    if format == "csv" {
        Ok(export_csv(&entries))
    } else {
        Ok(export_printable_html("MeiGit Project", &entries))
    }
}

#[tauri::command]
fn list_backups(
    state: State<'_, AppState>,
    query: Option<String>,
) -> Result<Vec<BackupManifest>, String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    engine.list_backups(query.as_deref()).map_err(|e| e.to_string())
}

#[tauri::command]
fn restore_backup(
    state: State<'_, AppState>,
    zip_filename: String,
) -> Result<Option<String>, String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    engine.restore_backup(&zip_filename).map_err(|e| e.to_string())
}

#[tauri::command]
fn run_health_check(state: State<'_, AppState>) -> Result<Vec<HealthCheckItem>, String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    if let Some(engine) = guard.as_ref() {
        Ok(engine.run_health_check())
    } else {
        Ok(vec![HealthCheckItem {
            id: "connect".into(),
            label: "Project connection".into(),
            tone: StatusTone::Warning,
            detail: "Paste an invite key to connect to your private project.".into(),
            fix_action_id: None,
            fix_label: None,
            auto_safe: true,
        }])
    }
}

#[tauri::command]
fn open_backup_folder(state: State<'_, AppState>) -> Result<(), String> {
    let dir = state
        .engine
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|e| e.vault_dir().to_path_buf()))
        .unwrap_or_else(|| state.paths.default_vault_dir.clone());
    open_folder(&dir).map_err(|e| e.to_string())
}

#[tauri::command]
fn export_diagnostics(state: State<'_, AppState>) -> Result<String, String> {
    let guard = state.engine.lock().map_err(|_| "State locked".to_string())?;
    let engine = guard.as_ref().ok_or_else(|| "Project not connected".to_string())?;
    Ok(engine.export_redacted_diagnostics())
}

#[tauri::command]
fn save_ai_key(
    state: State<'_, AppState>,
    api_key: String,
    passphrase: Option<String>,
) -> Result<String, String> {
    let store = if let Some(pass) = passphrase.as_deref().filter(|s| !s.is_empty()) {
        open_secret_store(state.paths.secret_vault_file.clone(), Some(pass))
            .map_err(|e| e.to_string())?
    } else {
        open_app_secret_store(&state.paths)?
    };
    store
        .set("meigit", "ai_api_key", api_key.trim())
        .map_err(|e| e.to_string())?;
    Ok(store.backend_name().to_string())
}

#[tauri::command]
fn reset_local_state(state: State<'_, AppState>) -> Result<(), String> {
    if let Ok(mut wg) = state.watcher_stop.lock() {
        if let Some(stop) = wg.take() {
            stop.store(true, Ordering::Relaxed);
        }
    }
    SyncEngine::reset_local_app_state(&state.paths).map_err(|e| e.to_string())?;
    if let Ok(mut guard) = state.engine.lock() {
        *guard = None;
    }
    Ok(())
}

fn format_cmd_error(code: &str, detail: &str) -> String {
    if let Some(entry) = lookup_error(code) {
        format!("{} ({})", entry.plain_sentence, detail)
    } else {
        detail.to_string()
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tracing_subscriber::fmt::init();
    let paths = unified_app_paths();
    let _ = paths.ensure_dirs();
    let (engine, recovery) = load_saved_engine(&paths);
    let gh_session = load_saved_github_session(&paths);

    tauri::Builder::default()
        .manage(AppState {
            paths,
            engine: Mutex::new(engine),
            last_recovery_msg: Mutex::new(recovery),
            gh_session: Mutex::new(gh_session),
            watcher_stop: Mutex::new(None),
        })
        .invoke_handler(tauri::generate_handler![
            get_bootstrap,
            get_catalog,
            github_login_start,
            github_login_poll,
            login_github_with_token,
            logout_github,
            list_github_projects,
            get_remembered_project_folders,
            list_repo_branches,
            pick_project_folder,
            open_github_project,
            open_workspace_folder,
            open_project_folder,
            list_local_storage,
            open_storage_item,
            delete_local_backups,
            delete_local_project,
            connect_with_invite,
            scan_models,
            compare_with_remote,
            push_unpushed_commits,
            push_single_commit,
            merge_remote_updates,
            overwrite_remote_owner,
            list_remote_changed_files,
            get_file_diff,
            preview_post,
            post_selected,
            post_selected_paths,
            get_updates,
            undo_last_pull,
            restore_protected_files,
            list_activity,
            undo_commit,
            export_activity_report,
            export_activity_file,
            list_backups,
            restore_backup,
            get_rules_file,
            save_rules_file,
            list_repo_tree,
            scan_repo_dependencies,
            list_savepoints,
            create_savepoint,
            restore_savepoint,
            list_offline_queue,
            queue_offline_post,
            remove_offline_queue_item,
            resolve_conflict,
            run_health_check,
            open_backup_folder,
            export_diagnostics,
            save_ai_key,
            save_ai_settings,
            reset_local_state,
            get_ssh_profile,
            ssh_connect_and_list,
            logout_ssh,
            ssh_list_files,
            ssh_read_file,
            ssh_write_file,
            ssh_git_status,
            ssh_git_log,
            ssh_run_command,
            ssh_git_diff,
            ssh_backup_list,
            ssh_backup_create,
            ssh_backup_restore,
            ssh_activity_list,
            ssh_read_file_with_mtime,
            ssh_write_file_checked,
            ssh_mkdir,
            ssh_rename,
            ssh_delete,
            ssh_copy,
            ssh_search,
            ssh_backup_files,
            ssh_backup_restore_file,
            ssh_presence_ping,
            ssh_list_processes,
            ssh_stop_process,
            ssh_start_process,
            ssh_server_metrics,
            ssh_list_member_logins,
            ssh_history_all,
            ssh_git_init,
            ssh_git_commit_all,
            ssh_git_history_rich,
            ssh_git_file_history,
            ssh_git_commit_detail,
            ssh_git_revert_commit,
            ssh_git_restore_file_at,
            ssh_git_branches,
            ssh_git_create_branch,
            ssh_git_checkout_branch,
            ssh_git_delete_branch,
            ssh_git_merge_branch,
            ssh_git_tags_list,
            ssh_git_create_release,
            ssh_git_stash_list,
            ssh_git_stash_save,
            ssh_git_stash_pop,
            ssh_git_blame,
            ssh_issues_list,
            ssh_issue_create,
            ssh_issue_update_status,
            ssh_issue_comment,
            ssh_commit_comments_list,
            ssh_commit_comment_add,
            ssh_rules_get,
            ssh_rules_save,
            ssh_webhook_test,
            ssh_env_read,
            ssh_env_save,
            ssh_download_file,
            ssh_upload_file_b64,
            ssh_sync_and_run_local,
        ])
        .run(tauri::generate_context!())
        .expect("error while running MeiGit desktop application");
}
