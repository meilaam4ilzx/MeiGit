use chrono::Utc;
use meigit_domain::path::validate_repo_path;
use meigit_domain::vault::{
    build_backup_filename, BackupFileRecord, BackupManifest, MANIFEST_SCHEMA_VERSION,
};
use meigit_domain::APP_VERSION;
use meigit_platform::{check_disk_space_bytes, current_os_name, is_executable, set_executable};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

const MANIFEST_ENTRY: &str = "manifest.json";
const FILES_PREFIX: &str = "files/";
const STREAM_BUF_LEN: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("zip error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("platform error: {0}")]
    Platform(#[from] meigit_platform::PlatformError),
    #[error("unsafe path in backup archive: {0}")]
    UnsafePath(String),
    #[error("missing manifest.json in backup archive")]
    MissingManifest,
    #[error("checksum mismatch for {path}: expected {expected}, actual {actual}")]
    ChecksumMismatch {
        path: String,
        expected: String,
        actual: String,
    },
    #[error("insufficient disk space for backup (need {needed} bytes, available {available} bytes)")]
    DiskFull { needed: u64, available: u64 },
}

#[derive(Debug, Clone)]
pub struct RetentionPolicy {
    pub max_count: usize,
    pub max_total_bytes: u64,
    pub max_age_days: i64,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            max_count: 100,
            max_total_bytes: 2 * 1024 * 1024 * 1024, // 2 GiB
            max_age_days: 90,
        }
    }
}

pub struct BackupVault {
    vault_dir: PathBuf,
}

impl BackupVault {
    pub fn new(vault_dir: PathBuf) -> Result<Self, VaultError> {
        fs::create_dir_all(&vault_dir)?;
        Ok(Self { vault_dir })
    }

    pub fn vault_dir(&self) -> &Path {
        &self.vault_dir
    }

    /// Create a portable, checksummed backup zip atomically (temp file + rename)
    /// using streaming I/O so RAM stays flat even on large binary files.
    pub fn create_backup(
        &self,
        repo_root: &Path,
        action_id: &str,
        short_action: &str,
        model_name: &str,
        author: &str,
        relative_paths: &[String],
    ) -> Result<BackupManifest, VaultError> {
        // Validate paths + estimate disk requirement.
        let mut total_bytes = 0u64;
        let mut validated = Vec::with_capacity(relative_paths.len());
        for rel in relative_paths {
            let norm = validate_repo_path(rel).map_err(|e| VaultError::UnsafePath(e.to_string()))?;
            let abs = repo_root.join(&norm);
            if abs.exists() && abs.is_file() {
                total_bytes = total_bytes.saturating_add(fs::metadata(&abs)?.len());
            }
            validated.push(norm);
        }

        let needed = total_bytes.saturating_add(4 * 1024 * 1024);
        if let Some(available) = check_disk_space_bytes(&self.vault_dir) {
            if available < needed {
                return Err(VaultError::DiskFull { needed, available });
            }
        }

        let now = Utc::now();
        let mut suffix = None;
        let zip_filename = loop {
            let candidate =
                build_backup_filename(now, action_id, short_action, model_name, author, suffix);
            if !self.vault_dir.join(&candidate).exists() {
                break candidate;
            }
            suffix = Some(suffix.unwrap_or(1) + 1);
        };

        let final_path = self.vault_dir.join(&zip_filename);
        let tmp_path = self.vault_dir.join(format!(".{zip_filename}.tmp"));

        let res = (|| -> Result<BackupManifest, VaultError> {
            let file = File::create(&tmp_path)?;
            let mut zip = ZipWriter::new(file);
            let mut records = Vec::new();
            let mut buf = vec![0u8; STREAM_BUF_LEN];

            for norm in &validated {
                let abs = repo_root.join(norm);
                // Reject symlinks unconditionally.
                if let Ok(meta) = fs::symlink_metadata(&abs) {
                    if meta.file_type().is_symlink() {
                        return Err(VaultError::UnsafePath(format!("symlink refused: {norm}")));
                    }
                    if meta.is_file() {
                        let exec = is_executable(&abs);
                        let mode = if exec { 0o100755 } else { 0o100644 };
                        let opts = SimpleFileOptions::default()
                            .compression_method(CompressionMethod::Deflated)
                            .unix_permissions(mode);

                        let entry_name = format!("{FILES_PREFIX}{norm}");
                        zip.start_file(&entry_name, opts)?;

                        let mut src = File::open(&abs)?;
                        let mut hasher = Sha256::new();
                        let mut size = 0u64;
                        loop {
                            let n = src.read(&mut buf)?;
                            if n == 0 {
                                break;
                            }
                            hasher.update(&buf[..n]);
                            zip.write_all(&buf[..n])?;
                            size += n as u64;
                        }
                        records.push(BackupFileRecord {
                            path: norm.clone(),
                            sha256: Some(hex::encode(hasher.finalize())),
                            size_bytes: size,
                            existed_before: true,
                            executable: exec,
                        });
                        continue;
                    }
                }
                records.push(BackupFileRecord {
                    path: norm.clone(),
                    sha256: None,
                    size_bytes: 0,
                    existed_before: false,
                    executable: false,
                });
            }

            let manifest = BackupManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                app_version: APP_VERSION.to_string(),
                action_id: action_id.to_string(),
                action_label: short_action.to_string(),
                model_name: model_name.to_string(),
                author: author.to_string(),
                utc_timestamp: now.to_rfc3339(),
                source_os: current_os_name().to_string(),
                zip_filename: zip_filename.clone(),
                files: records,
                extra: Default::default(),
            };

            let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
            zip.start_file(
                MANIFEST_ENTRY,
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
            )?;
            zip.write_all(&manifest_bytes)?;
            let inner_file = zip.finish()?;
            inner_file.sync_all()?;
            Ok(manifest)
        })();

        match res {
            Ok(manifest) => {
                fs::rename(&tmp_path, &final_path)?;
                Ok(manifest)
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                Err(e)
            }
        }
    }

    pub fn read_manifest(&self, zip_filename: &str) -> Result<BackupManifest, VaultError> {
        let safe_name = Path::new(zip_filename)
            .file_name()
            .ok_or_else(|| VaultError::UnsafePath(zip_filename.to_string()))?;
        let path = self.vault_dir.join(safe_name);
        let file = File::open(path)?;
        let mut archive = ZipArchive::new(file)?;
        let mut entry = archive
            .by_name(MANIFEST_ENTRY)
            .map_err(|_| VaultError::MissingManifest)?;
        let mut json = String::new();
        entry.read_to_string(&mut json)?;
        Ok(serde_json::from_str(&json)?)
    }

    /// List manifests in reverse chronological order, optionally filtering by query.
    pub fn list_backups(&self, query: Option<&str>) -> Result<Vec<BackupManifest>, VaultError> {
        let q = query.map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());
        let mut manifests = Vec::new();
        for entry in fs::read_dir(&self.vault_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("zip") {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            match self.read_manifest(name) {
                Ok(m) => {
                    if let Some(ref needle) = q {
                        let hay = format!(
                            "{} {} {} {} {}",
                            m.action_id, m.model_name, m.author, m.utc_timestamp, m.zip_filename
                        )
                        .to_lowercase();
                        if !hay.contains(needle) {
                            continue;
                        }
                    }
                    manifests.push(m);
                }
                Err(err) => {
                    tracing::warn!(zip = name, %err, "skipping unreadable backup zip");
                }
            }
        }
        manifests.sort_by(|a, b| b.utc_timestamp.cmp(&a.utc_timestamp));
        Ok(manifests)
    }

    /// Verify every SHA-256 checksum inside a backup zip without extracting.
    pub fn verify_backup(&self, zip_filename: &str) -> Result<BackupManifest, VaultError> {
        let manifest = self.read_manifest(zip_filename)?;
        let safe_name = Path::new(zip_filename)
            .file_name()
            .ok_or_else(|| VaultError::UnsafePath(zip_filename.to_string()))?;
        let mut archive = ZipArchive::new(File::open(self.vault_dir.join(safe_name))?)?;
        let mut buf = vec![0u8; STREAM_BUF_LEN];

        for rec in &manifest.files {
            validate_repo_path(&rec.path).map_err(|e| VaultError::UnsafePath(e.to_string()))?;
            if !rec.existed_before {
                continue;
            }
            let entry_name = format!("{FILES_PREFIX}{}", rec.path);
            let mut zf = archive.by_name(&entry_name)?;
            let mut hasher = Sha256::new();
            loop {
                let n = zf.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            let actual = hex::encode(hasher.finalize());
            if let Some(ref expected) = rec.sha256 {
                if &actual != expected {
                    return Err(VaultError::ChecksumMismatch {
                        path: rec.path.clone(),
                        expected: expected.clone(),
                        actual,
                    });
                }
            }
        }
        Ok(manifest)
    }

    /// Safely restore a backup zip into `repo_root`.
    /// ALWAYS verifies checksums first and optionally creates a safety backup of the
    /// current state before overwriting/removing any file.
    pub fn restore_backup(
        &self,
        zip_filename: &str,
        repo_root: &Path,
        backup_current_first: bool,
        author: &str,
    ) -> Result<Option<BackupManifest>, VaultError> {
        let manifest = self.verify_backup(zip_filename)?;

        let pre_backup = if backup_current_first {
            let paths: Vec<String> = manifest.files.iter().map(|f| f.path.clone()).collect();
            Some(self.create_backup(
                repo_root,
                "RESTORE",
                "Restore",
                &manifest.model_name,
                author,
                &paths,
            )?)
        } else {
            None
        };

        let safe_name = Path::new(zip_filename)
            .file_name()
            .ok_or_else(|| VaultError::UnsafePath(zip_filename.to_string()))?;
        let mut archive = ZipArchive::new(File::open(self.vault_dir.join(safe_name))?)?;
        let mut buf = vec![0u8; STREAM_BUF_LEN];

        for rec in &manifest.files {
            let norm =
                validate_repo_path(&rec.path).map_err(|e| VaultError::UnsafePath(e.to_string()))?;
            let dest = repo_root.join(&norm);
            if !rec.existed_before {
                if dest.exists() && dest.is_file() {
                    fs::remove_file(&dest)?;
                }
                continue;
            }
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            let entry_name = format!("{FILES_PREFIX}{norm}");
            let mut zf = archive.by_name(&entry_name)?;
            let tmp = dest.with_extension("meigit_restore_tmp");
            {
                let mut out = File::create(&tmp)?;
                loop {
                    let n = zf.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    out.write_all(&buf[..n])?;
                }
                out.sync_all()?;
            }
            fs::rename(&tmp, &dest)?;
            if rec.executable {
                let _ = set_executable(&dest, true);
            }
        }

        Ok(pre_backup)
    }

    pub fn prune(&self, policy: &RetentionPolicy) -> Result<usize, VaultError> {
        let manifests = self.list_backups(None)?;
        let mut removed = 0usize;
        let mut total_size = 0u64;
        let now = Utc::now();

        for (idx, m) in manifests.iter().enumerate() {
            let path = self.vault_dir.join(&m.zip_filename);
            let file_size = fs::metadata(&path).map(|md| md.len()).unwrap_or(0);
            let too_old = chrono::DateTime::parse_from_rfc3339(&m.utc_timestamp)
                .map(|dt| (now - dt.with_timezone(&Utc)).num_days() > policy.max_age_days)
                .unwrap_or(false);
            let over_count = idx >= policy.max_count;
            let over_size = total_size.saturating_add(file_size) > policy.max_total_bytes;

            if too_old || over_count || over_size {
                if fs::remove_file(&path).is_ok() {
                    removed += 1;
                }
            } else {
                total_size = total_size.saturating_add(file_size);
            }
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn backup_verify_and_restore_roundtrip() {
        let repo = tempdir().unwrap();
        let vault_dir = tempdir().unwrap();
        let vault = BackupVault::new(vault_dir.path().to_path_buf()).unwrap();

        let target = repo.path().join("Models/Combat/hero.rs");
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(&target, b"fn dmg() -> i32 { 10 }\n").unwrap();

        let manifest = vault
            .create_backup(
                repo.path(),
                "ACT-0010",
                "Post Model",
                "Combat",
                "Minh",
                &["Models/Combat/hero.rs".into(), "Models/Combat/new.rs".into()],
            )
            .unwrap();
        assert!(vault.verify_backup(&manifest.zip_filename).is_ok());

        // Mutate + add new file.
        fs::write(&target, b"fn dmg() -> i32 { 999 }\n").unwrap();
        let added = repo.path().join("Models/Combat/new.rs");
        fs::write(&added, b"new file").unwrap();

        let safety = vault
            .restore_backup(&manifest.zip_filename, repo.path(), true, "Owner")
            .unwrap();
        assert!(safety.is_some());
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "fn dmg() -> i32 { 10 }\n"
        );
        assert!(!added.exists());
    }
}
