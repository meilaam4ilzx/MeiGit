use argon2::Argon2;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use directories::ProjectDirs;
use notify::{Config as NotifyConfig, RecommendedWatcher, RecursiveMode, Watcher};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("secret store unavailable: {0}")]
    KeyringUnavailable(String),
    #[error("secret vault passphrase required")]
    PassphraseRequired,
    #[error("encryption/decryption failed (wrong passphrase or corrupted vault)")]
    CryptoFailed,
    #[error("secret not found: {0}")]
    SecretNotFound(String),
    #[error("watcher error: {0}")]
    Watch(String),
    #[error("failed to launch external folder: {0}")]
    OpenFolder(String),
    #[error("insufficient disk space: need {needed_bytes} bytes, available {available_bytes} bytes")]
    DiskFull {
        needed_bytes: u64,
        available_bytes: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppPaths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub default_vault_dir: PathBuf,
    pub log_dir: PathBuf,
    pub secret_vault_file: PathBuf,
}

impl AppPaths {
    pub fn discover() -> Self {
        if let Some(dirs) = ProjectDirs::from("com", "meigit", "MeiGit") {
            let data = dirs.data_local_dir().to_path_buf();
            let config = dirs.config_dir().to_path_buf();
            return Self {
                default_vault_dir: data.join("Backups"),
                log_dir: data.join("logs"),
                secret_vault_file: config.join("secrets.enc.json"),
                config_dir: config,
                data_dir: data,
            };
        }
        let fallback = PathBuf::from(".meigit-data");
        Self {
            default_vault_dir: fallback.join("Backups"),
            log_dir: fallback.join("logs"),
            secret_vault_file: fallback.join("secrets.enc.json"),
            config_dir: fallback.join("config"),
            data_dir: fallback,
        }
    }

    pub fn ensure_dirs(&self) -> Result<(), PlatformError> {
        fs::create_dir_all(&self.config_dir)?;
        fs::create_dir_all(&self.data_dir)?;
        fs::create_dir_all(&self.default_vault_dir)?;
        fs::create_dir_all(&self.log_dir)?;
        Ok(())
    }
}

/// Trait isolating OS keychain storage (Windows Credential Manager / Linux Secret Service /
/// macOS Keychain) plus mandatory encrypted-file fallback when no keyring is available.
pub trait SecretStore: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn is_encrypted_fallback(&self) -> bool;
    fn set(&self, service: &str, key: &str, value: &str) -> Result<(), PlatformError>;
    fn get(&self, service: &str, key: &str) -> Result<String, PlatformError>;
    fn delete(&self, service: &str, key: &str) -> Result<(), PlatformError>;
}

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedVaultFile {
    version: u32,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

/// Encrypted file-based secret store using Argon2id + XChaCha20-Poly1305.
/// Never writes secrets in plain text; enforces mode 0600 on Unix.
pub struct EncryptedFileSecretStore {
    path: PathBuf,
    passphrase: String,
}

impl EncryptedFileSecretStore {
    pub fn new(path: PathBuf, passphrase: impl Into<String>) -> Result<Self, PlatformError> {
        let pass = passphrase.into();
        if pass.is_empty() {
            return Err(PlatformError::PassphraseRequired);
        }
        Ok(Self {
            path,
            passphrase: pass,
        })
    }

    fn derive_key(&self, salt: &[u8]) -> Result<[u8; 32], PlatformError> {
        let mut key = [0u8; 32];
        Argon2::default()
            .hash_password_into(self.passphrase.as_bytes(), salt, &mut key)
            .map_err(|_| PlatformError::CryptoFailed)?;
        Ok(key)
    }

    fn load_map(&self) -> Result<BTreeMap<String, String>, PlatformError> {
        if !self.path.exists() {
            return Ok(BTreeMap::new());
        }
        let raw = fs::read_to_string(&self.path)?;
        let vf: EncryptedVaultFile = serde_json::from_str(&raw)?;
        let salt = B64
            .decode(&vf.salt_b64)
            .map_err(|_| PlatformError::CryptoFailed)?;
        let nonce_bytes = B64
            .decode(&vf.nonce_b64)
            .map_err(|_| PlatformError::CryptoFailed)?;
        let ct = B64
            .decode(&vf.ciphertext_b64)
            .map_err(|_| PlatformError::CryptoFailed)?;
        if nonce_bytes.len() != 24 {
            return Err(PlatformError::CryptoFailed);
        }
        let key = self.derive_key(&salt)?;
        let cipher = XChaCha20Poly1305::new(&key.into());
        let nonce = XNonce::from_slice(&nonce_bytes);
        let plain = cipher
            .decrypt(nonce, ct.as_ref())
            .map_err(|_| PlatformError::CryptoFailed)?;
        let map: BTreeMap<String, String> = serde_json::from_slice(&plain)?;
        Ok(map)
    }

    fn save_map(&self, map: &BTreeMap<String, String>) -> Result<(), PlatformError> {
        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 24];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce_bytes);
        let key = self.derive_key(&salt)?;
        let cipher = XChaCha20Poly1305::new(&key.into());
        let plain = serde_json::to_vec(map)?;
        let ct = cipher
            .encrypt(XNonce::from_slice(&nonce_bytes), plain.as_ref())
            .map_err(|_| PlatformError::CryptoFailed)?;
        let vf = EncryptedVaultFile {
            version: 1,
            salt_b64: B64.encode(salt),
            nonce_b64: B64.encode(nonce_bytes),
            ciphertext_b64: B64.encode(ct),
        };
        let encoded = serde_json::to_vec_pretty(&vf)?;
        atomic_write_bytes(&self.path, &encoded)?;
        set_restrictive_permissions(&self.path)?;
        Ok(())
    }

    fn entry_key(service: &str, key: &str) -> String {
        format!("{service}::{key}")
    }
}

impl SecretStore for EncryptedFileSecretStore {
    fn backend_name(&self) -> &'static str {
        "encrypted-file (Argon2id + XChaCha20-Poly1305)"
    }
    fn is_encrypted_fallback(&self) -> bool {
        true
    }
    fn set(&self, service: &str, key: &str, value: &str) -> Result<(), PlatformError> {
        let mut map = self.load_map()?;
        map.insert(Self::entry_key(service, key), value.to_string());
        self.save_map(&map)
    }
    fn get(&self, service: &str, key: &str) -> Result<String, PlatformError> {
        let map = self.load_map()?;
        map.get(&Self::entry_key(service, key))
            .cloned()
            .ok_or_else(|| PlatformError::SecretNotFound(key.to_string()))
    }
    fn delete(&self, service: &str, key: &str) -> Result<(), PlatformError> {
        let mut map = self.load_map()?;
        map.remove(&Self::entry_key(service, key));
        self.save_map(&map)
    }
}

#[cfg(target_os = "linux")]
pub struct LinuxSecretServiceStore;

#[cfg(target_os = "linux")]
impl LinuxSecretServiceStore {
    pub fn is_available() -> bool {
        if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
            return false;
        }
        // `secret-tool` has no `--version` flag; probe the Secret Service D-Bus name directly.
        Command::new("secret-tool")
            .args(["lookup", "service", "__meigit_probe__", "key", "__probe__"])
            .output()
            .map(|o| {
                let err = String::from_utf8_lossy(&o.stderr).to_lowercase();
                !err.contains("not activatable")
                    && !err.contains("cannot spawn")
                    && !err.contains("failed to connect")
                    && !err.contains("no such file")
            })
            .unwrap_or(false)
    }
}

#[cfg(target_os = "linux")]
impl SecretStore for LinuxSecretServiceStore {
    fn backend_name(&self) -> &'static str {
        "Linux Secret Service (libsecret)"
    }
    fn is_encrypted_fallback(&self) -> bool {
        false
    }
    fn set(&self, service: &str, key: &str, value: &str) -> Result<(), PlatformError> {
        let mut child = Command::new("secret-tool")
            .args([
                "store",
                "--label",
                &format!("MeiGit: {key}"),
                "service",
                service,
                "key",
                key,
            ])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| PlatformError::KeyringUnavailable(e.to_string()))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(value.as_bytes())?;
        }
        let status = child.wait()?;
        if status.success() {
            Ok(())
        } else {
            Err(PlatformError::KeyringUnavailable(
                "secret-tool store returned non-zero status".into(),
            ))
        }
    }
    fn get(&self, service: &str, key: &str) -> Result<String, PlatformError> {
        let output = Command::new("secret-tool")
            .args(["lookup", "service", service, "key", key])
            .output()
            .map_err(|e| PlatformError::KeyringUnavailable(e.to_string()))?;
        if !output.status.success() {
            return Err(PlatformError::SecretNotFound(key.to_string()));
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim_end().to_string())
    }
    fn delete(&self, service: &str, key: &str) -> Result<(), PlatformError> {
        let _ = Command::new("secret-tool")
            .args(["clear", "service", service, "key", key])
            .output();
        Ok(())
    }
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
pub struct NativeKeyringStore;

#[cfg(any(target_os = "windows", target_os = "macos"))]
impl SecretStore for NativeKeyringStore {
    fn backend_name(&self) -> &'static str {
        #[cfg(target_os = "windows")]
        {
            "Windows Credential Manager"
        }
        #[cfg(target_os = "macos")]
        {
            "macOS Keychain"
        }
    }
    fn is_encrypted_fallback(&self) -> bool {
        false
    }
    fn set(&self, service: &str, key: &str, value: &str) -> Result<(), PlatformError> {
        let entry = keyring::Entry::new(service, key)
            .map_err(|e| PlatformError::KeyringUnavailable(e.to_string()))?;
        entry
            .set_password(value)
            .map_err(|e| PlatformError::KeyringUnavailable(e.to_string()))
    }
    fn get(&self, service: &str, key: &str) -> Result<String, PlatformError> {
        let entry = keyring::Entry::new(service, key)
            .map_err(|e| PlatformError::KeyringUnavailable(e.to_string()))?;
        entry
            .get_password()
            .map_err(|_| PlatformError::SecretNotFound(key.to_string()))
    }
    fn delete(&self, service: &str, key: &str) -> Result<(), PlatformError> {
        if let Ok(entry) = keyring::Entry::new(service, key) {
            let _ = entry.delete_credential();
        }
        Ok(())
    }
}

pub fn probe_keyring_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        LinuxSecretServiceStore::is_available()
    }
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        true
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        false
    }
}

/// Choose the OS-native keychain if available; otherwise require an explicit
/// encrypted-vault passphrase (never falls back to plaintext).
pub fn open_secret_store(
    vault_path: PathBuf,
    fallback_passphrase: Option<&str>,
) -> Result<Box<dyn SecretStore>, PlatformError> {
    #[cfg(target_os = "linux")]
    {
        if LinuxSecretServiceStore::is_available() {
            return Ok(Box::new(LinuxSecretServiceStore));
        }
    }
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        let _ = (&vault_path, fallback_passphrase);
        Ok(Box::new(NativeKeyringStore))
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        match fallback_passphrase {
            Some(pass) if !pass.is_empty() => {
                Ok(Box::new(EncryptedFileSecretStore::new(vault_path, pass)?))
            }
            _ => Err(PlatformError::PassphraseRequired),
        }
    }
}

/// Atomic file write: write temp file in same directory, fsync, then rename.
pub fn atomic_write_bytes(target: &Path, bytes: &[u8]) -> Result<(), PlatformError> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = target.with_extension(format!("tmp.{}", uuid_like_nonce()));
    {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, target)?;
    Ok(())
}

fn uuid_like_nonce() -> u64 {
    let mut b = [0u8; 8];
    OsRng.fill_bytes(&mut b);
    u64::from_le_bytes(b)
}

#[cfg(unix)]
pub fn set_restrictive_permissions(path: &Path) -> Result<(), PlatformError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
pub fn set_restrictive_permissions(_path: &Path) -> Result<(), PlatformError> {
    Ok(())
}

#[cfg(unix)]
pub fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
pub fn is_executable(_path: &Path) -> bool {
    false
}

#[cfg(unix)]
pub fn set_executable(path: &Path, exec: bool) -> Result<(), PlatformError> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path)?.permissions();
    let mode = perms.mode();
    let next = if exec { mode | 0o111 } else { mode & !0o111 };
    perms.set_mode(next);
    fs::set_permissions(path, perms)?;
    Ok(())
}

#[cfg(not(unix))]
pub fn set_executable(_path: &Path, _exec: bool) -> Result<(), PlatformError> {
    Ok(())
}

/// Probe Linux inotify watch limit (returns `None` on non-Linux).
pub fn linux_inotify_max_watches() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        fs::read_to_string("/proc/sys/fs/inotify/max_user_watches")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Rough cross-platform free-space check via OS statvfs/PowerShell-free fallback.
pub fn check_disk_space_bytes(path: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        let out = Command::new("df")
            .arg("-Pk")
            .arg(path)
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let line = text.lines().nth(1)?;
        let avail_kb = line.split_whitespace().nth(3)?.parse::<u64>().ok()?;
        Some(avail_kb.saturating_mul(1024))
    }
    #[cfg(windows)]
    {
        let out = Command::new("cmd")
            .args(["/C", "dir", "/-C", &path.to_string_lossy()])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines().rev() {
            if line.contains("bytes free") {
                let num: String = line.chars().filter(|c| c.is_ascii_digit()).collect();
                if let Ok(v) = num.parse::<u64>() {
                    return Some(v);
                }
            }
        }
        None
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        None
    }
}

/// Open a folder in the OS file manager (handles Linux desktops without a single standard manager).
pub fn open_folder(path: &Path) -> Result<(), PlatformError> {
    if !path.exists() {
        fs::create_dir_all(path)?;
    }
    #[cfg(target_os = "windows")]
    {
        Command::new("explorer")
            .arg(path)
            .spawn()
            .map_err(|e| PlatformError::OpenFolder(e.to_string()))?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(path)
            .spawn()
            .map_err(|e| PlatformError::OpenFolder(e.to_string()))?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        for tool in ["xdg-open", "gio", "nautilus", "dolphin", "thunar"] {
            let mut cmd = Command::new(tool);
            if tool == "gio" {
                cmd.arg("open");
            }
            if cmd.arg(path).spawn().is_ok() {
                return Ok(());
            }
        }
        Err(PlatformError::OpenFolder(
            "no file manager launcher found (tried xdg-open, gio, nautilus, dolphin, thunar)".into(),
        ))
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        Err(PlatformError::OpenFolder("unsupported OS".into()))
    }
}

/// Open a native OS folder selection dialog and return the chosen path, or `None` if cancelled.
pub fn pick_folder(title: &str) -> Result<Option<PathBuf>, PlatformError> {
    #[cfg(target_os = "windows")]
    {
        let escaped = title.replace('\'', "''");
        let script = format!(
            "Add-Type -AssemblyName System.Windows.Forms; \
             $d = New-Object System.Windows.Forms.FolderBrowserDialog; \
             $d.Description = '{escaped}'; \
             if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {{ Write-Output $d.SelectedPath }}"
        );
        let out = Command::new("powershell")
            .args(["-NoProfile", "-Sta", "-Command", &script])
            .output()
            .map_err(|e| PlatformError::OpenFolder(e.to_string()))?;
        let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if text.is_empty() {
            Ok(None)
        } else {
            Ok(Some(PathBuf::from(text)))
        }
    }
    #[cfg(target_os = "macos")]
    {
        let escaped = title.replace('"', "\\\"");
        let out = Command::new("osascript")
            .args([
                "-e",
                &format!("POSIX path of (choose folder with prompt \"{escaped}\")"),
            ])
            .output()
            .map_err(|e| PlatformError::OpenFolder(e.to_string()))?;
        if !out.status.success() {
            return Ok(None);
        }
        let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if text.is_empty() {
            Ok(None)
        } else {
            Ok(Some(PathBuf::from(text)))
        }
    }
    #[cfg(target_os = "linux")]
    {
        let start_dir = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let candidates: Vec<(&str, Vec<String>)> = vec![
            (
                "zenity",
                vec![
                    "--file-selection".into(),
                    "--directory".into(),
                    format!("--title={title}"),
                ],
            ),
            (
                "kdialog",
                vec![
                    "--getexistingdirectory".into(),
                    start_dir.to_string_lossy().to_string(),
                    "--title".into(),
                    title.into(),
                ],
            ),
        ];
        for (tool, args) in candidates {
            match Command::new(tool).args(&args).output() {
                Ok(out) => {
                    if !out.status.success() {
                        return Ok(None);
                    }
                    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    return Ok(if text.is_empty() {
                        None
                    } else {
                        Some(PathBuf::from(text))
                    });
                }
                Err(_) => continue,
            }
        }
        Err(PlatformError::OpenFolder(
            "không tìm thấy công cụ chọn thư mục (đã thử zenity, kdialog)".into(),
        ))
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = title;
        Err(PlatformError::OpenFolder("unsupported OS".into()))
    }
}

/// Event-driven, zero-polling file watcher with backoff/debounce.
pub struct DebouncedWatcher {
    _watcher: RecommendedWatcher,
    rx: Receiver<PathBuf>,
    debounce: Duration,
    last_emit: Option<Instant>,
}

impl DebouncedWatcher {
    pub fn watch_dir(root: &Path, debounce_ms: u64) -> Result<Self, PlatformError> {
        let (tx, rx) = mpsc::channel();
        let mut watcher = RecommendedWatcher::new(
            move |res: Result<notify::Event, notify::Error>| {
                if let Ok(ev) = res {
                    for p in ev.paths {
                        // Ignore internal .git churn to keep idle CPU near zero.
                        if !p.components().any(|c| c.as_os_str() == ".git") {
                            let _ = tx.send(p);
                        }
                    }
                }
            },
            NotifyConfig::default(),
        )
        .map_err(|e| PlatformError::Watch(e.to_string()))?;

        watcher
            .watch(root, RecursiveMode::Recursive)
            .map_err(|e| PlatformError::Watch(e.to_string()))?;

        Ok(Self {
            _watcher: watcher,
            rx,
            debounce: Duration::from_millis(debounce_ms),
            last_emit: None,
        })
    }

    pub fn try_drain_changed(&mut self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        while let Ok(p) = self.rx.try_recv() {
            out.push(p);
        }
        if out.is_empty() {
            return out;
        }
        if let Some(last) = self.last_emit {
            if last.elapsed() < self.debounce {
                return Vec::new();
            }
        }
        self.last_emit = Some(Instant::now());
        out
    }
}

/// Send a native desktop notification (best-effort; never errors core sync flows).
pub fn send_notification(title: &str, body: &str) {
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("notify-send").args([title, body]).spawn();
    }
    #[cfg(target_os = "windows")]
    {
        tracing::info!(title, body, "notification");
    }
    #[cfg(target_os = "macos")]
    {
        let script = format!(
            "display notification \"{}\" with title \"{}\"",
            body.replace('"', "'"),
            title.replace('"', "'")
        );
        let _ = Command::new("osascript").args(["-e", &script]).spawn();
    }
}

pub fn current_os_name() -> &'static str {
    std::env::consts::OS
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn encrypted_fallback_vault_roundtrips_and_rejects_wrong_passphrase() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("secrets.enc.json");

        let store = EncryptedFileSecretStore::new(file.clone(), "correct-horse-battery").unwrap();
        store.set("meigit", "ai_key", "sk-secret-123").unwrap();
        assert_eq!(store.get("meigit", "ai_key").unwrap(), "sk-secret-123");

        let raw = fs::read_to_string(&file).unwrap();
        assert!(!raw.contains("sk-secret-123"));

        let wrong = EncryptedFileSecretStore::new(file, "wrong-pass").unwrap();
        assert!(matches!(
            wrong.get("meigit", "ai_key"),
            Err(PlatformError::CryptoFailed)
        ));
    }
}
