use meigit_domain::models::{ChangeKind, FileChange};
use meigit_domain::path::{detect_path_collisions, normalize_nfc_posix, validate_repo_path, Collision};
use meigit_domain::rules::{CompiledRules, PathDecision};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;
use thiserror::Error;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchSyncStatus {
    pub ahead: u32,
    pub behind: u32,
    pub unpushed_commits: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteChangedFile {
    pub path: String,
    pub status: String,
    pub direction: String, // "ahead" | "behind"
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitCommitSummary {
    pub oid: String,
    pub short_oid: String,
    pub author: String,
    pub utc_timestamp: String,
    pub subject: String,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SavePointInfo {
    pub name: String,
    pub tag: String,
    pub oid: String,
    pub utc_timestamp: String,
    pub note: String,
}

#[derive(Debug, Error)]
pub enum GitError {
    #[error("git binary is not installed or unavailable")]
    GitMissing,
    #[error("git command failed ({cmd}): {stderr}")]
    CommandFailed { cmd: String, stderr: String },
    #[error("remote moved before post completed")]
    RemoteMoved,
    #[error("merge conflict in files: {0:?}")]
    MergeConflict(Vec<String>),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("unsafe path: {0}")]
    UnsafePath(String),
}

#[derive(Debug, Clone)]
pub struct GitClient {
    repo_root: PathBuf,
    branch: String,
}

impl GitClient {
    pub fn new(repo_root: PathBuf, branch: impl Into<String>) -> Self {
        Self {
            repo_root,
            branch: branch.into(),
        }
    }

    pub fn repo_root(&self) -> &Path {
        &self.repo_root
    }

    pub fn branch(&self) -> &str {
        &self.branch
    }

    /// Check whether `git` CLI is installed and return its version string.
    pub fn probe_git_version() -> Result<String, GitError> {
        let out = Command::new("git")
            .arg("--version")
            .output()
            .map_err(|_| GitError::GitMissing)?;
        if !out.status.success() {
            return Err(GitError::GitMissing);
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    pub fn probe_lfs_installed() -> bool {
        Command::new("git")
            .args(["lfs", "version"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    /// Execute a strictly allowlisted Git command with safe cross-OS flags.
    /// No force-push, no `reset --hard`, no interactive terminal prompts.
    fn run_git(&self, args: &[&str], auth_header: Option<&str>) -> Result<String, GitError> {
        let mut cmd = Command::new("git");
        cmd.current_dir(&self.repo_root)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("LC_ALL", "C")
            .arg("-c")
            .arg("core.quotepath=false")
            .arg("-c")
            .arg("core.symlinks=false")
            .arg("-c")
            .arg("core.longpaths=true");

        if let Some(header) = auth_header {
            cmd.arg("-c").arg(format!("http.extraHeader={header}"));
        }
        cmd.args(args);

        let out = cmd.output().map_err(|_| GitError::GitMissing)?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let lower = stderr.to_lowercase();
            if lower.contains("non-fast-forward") || lower.contains("fetch first") {
                return Err(GitError::RemoteMoved);
            }
            return Err(GitError::CommandFailed {
                cmd: args.first().copied().unwrap_or("git").to_string(),
                stderr,
            });
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }

    /// Clone a project repository with cross-OS-safe defaults.
    /// Handles brand-new empty repositories cleanly (where remote branch doesn't exist yet).
    pub fn clone_repo(
        url: &str,
        dest: &Path,
        branch: &str,
        auth_header: Option<&str>,
    ) -> Result<Self, GitError> {
        let attempt = |with_branch: bool| {
            let mut cmd = Command::new("git");
            cmd.env("GIT_TERMINAL_PROMPT", "0")
                .env("LC_ALL", "C")
                .arg("-c")
                .arg("core.symlinks=false")
                .arg("-c")
                .arg("core.longpaths=true");
            if let Some(header) = auth_header {
                cmd.arg("-c").arg(format!("http.extraHeader={header}"));
            }
            if with_branch {
                cmd.args(["clone", "--branch", branch, url, &dest.to_string_lossy()]);
            } else {
                cmd.args(["clone", url, &dest.to_string_lossy()]);
            }
            cmd.output()
        };

        let mut used_empty_fallback = false;
        let mut out = attempt(true).map_err(|_| GitError::GitMissing)?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).to_lowercase();
            if stderr.contains("not found in upstream") {
                used_empty_fallback = true;
                out = attempt(false).map_err(|_| GitError::GitMissing)?;
            }
        }
        if !out.status.success() {
            return Err(GitError::CommandFailed {
                cmd: "clone".into(),
                stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            });
        }
        let client = Self::new(dest.to_path_buf(), branch);
        if used_empty_fallback {
            let _ = client.run_git(&["symbolic-ref", "HEAD", &format!("refs/heads/{branch}")], None);
        }
        let _ = client.run_git(&["config", "core.autocrlf", "false"], None);
        let _ = client.run_git(&["config", "core.ignorecase", "false"], None);
        Ok(client)
    }

    pub fn set_identity(&self, name: &str, email: &str) -> Result<(), GitError> {
        self.run_git(&["config", "user.name", name], None)?;
        self.run_git(&["config", "user.email", email], None)?;
        Ok(())
    }

    /// Safely fetch and switch to another branch without force or resetting local edits.
    pub fn switch_branch(&self, target_branch: &str, auth_header: Option<&str>) -> Result<(), GitError> {
        let current = self
            .run_git(&["rev-parse", "--abbrev-ref", "HEAD"], None)
            .unwrap_or_default()
            .trim()
            .to_string();
        if current == target_branch {
            return Ok(());
        }
        let _ = self.run_git(&["fetch", "origin", target_branch], auth_header);
        if self.run_git(&["checkout", target_branch], None).is_ok() {
            return Ok(());
        }
        self.run_git(
            &[
                "checkout",
                "-B",
                target_branch,
                &format!("origin/{target_branch}"),
            ],
            None,
        )?;
        Ok(())
    }

    pub fn head_oid(&self) -> Result<String, GitError> {
        Ok(self.run_git(&["rev-parse", "HEAD"], None)?.trim().to_string())
    }

    pub fn list_tracked_files(&self) -> Result<Vec<String>, GitError> {
        let out = self.run_git(&["ls-files", "-z"], None)?;
        Ok(out
            .split('\0')
            .filter(|s| !s.is_empty())
            .map(normalize_nfc_posix)
            .collect())
    }

    pub fn scan_collisions(&self) -> Result<Vec<Collision>, GitError> {
        let files = self.list_tracked_files()?;
        Ok(detect_path_collisions(&files))
    }

    /// Scan working tree changes (`git status --porcelain=v1 -z -uall`) and classify
    /// every file against compiled `.syncrules.json`.
    pub fn scan_changes(
        &self,
        rules: &CompiledRules,
        member: &str,
        role: meigit_domain::models::Role,
    ) -> Result<Vec<FileChange>, GitError> {
        let raw = self.run_git(&["status", "--porcelain=v1", "-z", "-uall"], None)?;
        let mut tokens = raw.split('\0').filter(|t| !t.is_empty()).peekable();
        let mut changes = Vec::new();

        while let Some(entry) = tokens.next() {
            if entry.len() < 4 {
                continue;
            }
            let code = &entry[0..2];
            let path_part = &entry[3..];
            let (kind, old_path) = if code.starts_with('R') || code.ends_with('R') {
                let prev = tokens.next().map(normalize_nfc_posix);
                (ChangeKind::Renamed, prev)
            } else if code.contains('D') {
                (ChangeKind::Deleted, None)
            } else if code.contains('A') || code == "??" {
                (ChangeKind::Added, None)
            } else {
                (ChangeKind::Modified, None)
            };

            let norm_path = normalize_nfc_posix(path_part);
            let decision = match (&old_path, kind) {
                (Some(old), ChangeKind::Renamed) => rules.evaluate_rename(old, &norm_path, member, role),
                _ => rules.evaluate(&norm_path, member, role),
            };

            let (model_name, rule_blocked, block_reason) = match decision {
                PathDecision::Allowed { model_name } => (model_name, false, None),
                PathDecision::BlockedLocked { matched_pattern } => (
                    "Protected".into(),
                    true,
                    Some(format!("Protected path rule '{matched_pattern}' blocks editing.")),
                ),
                PathDecision::BlockedOutsideAllowed => (
                    "Outside Allowed".into(),
                    true,
                    Some("This file is outside Allowed project folders.".into()),
                ),
                PathDecision::BlockedOutsideMemberScope => (
                    "Out of Scope".into(),
                    true,
                    Some("This file is outside your assigned member scope.".into()),
                ),
                PathDecision::BlockedInvalidPath(err) => {
                    ("Unsafe Path".into(), true, Some(err.to_string()))
                }
            };

            let abs = self.repo_root.join(&norm_path);
            let size_bytes = std::fs::metadata(&abs).map(|m| m.len()).unwrap_or(0);
            let is_binary = is_likely_binary(&abs);

            changes.push(FileChange {
                path: norm_path,
                old_path,
                kind,
                is_binary,
                size_bytes,
                model_name,
                rule_blocked,
                block_reason,
            });
        }

        changes.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(changes)
    }

    pub fn diff_for_paths(&self, paths: &[String]) -> Result<String, GitError> {
        let mut args = vec!["diff", "HEAD", "--"];
        let refs: Vec<&str> = paths.iter().map(|s| s.as_str()).collect();
        args.extend(refs);
        self.run_git(&args, None)
    }

    /// Return a unified text diff for a single file across scopes:
    /// - `"working"`: uncommitted edits/deletes OR full added lines for untracked files (no commit required!)
    /// - `"ahead"`: diff between `origin/<branch>` and local `HEAD`
    /// - `"behind"`: diff between local `HEAD` and `origin/<branch>`
    /// - `"commit:<oid>"`: diff introduced by a specific commit
    pub fn diff_for_file(
        &self,
        path: &str,
        is_untracked: bool,
        scope: &str,
    ) -> Result<String, GitError> {
        let norm = validate_repo_path(path).map_err(|e| GitError::UnsafePath(e.to_string()))?;
        let out = if let Some(oid) = scope.strip_prefix("commit:") {
            let parent = format!("{oid}^");
            self.run_git(&["diff", "--no-color", &parent, oid, "--", &norm], None)
                .or_else(|_| self.run_git(&["show", "--no-color", "--format=", oid, "--", &norm], None))?
        } else if scope == "ahead" {
            let range = format!("origin/{}..HEAD", self.branch);
            self.run_git(&["diff", "--no-color", &range, "--", &norm], None)?
        } else if scope == "behind" {
            let range = format!("HEAD..origin/{}", self.branch);
            self.run_git(&["diff", "--no-color", &range, "--", &norm], None)?
        } else if is_untracked {
            let abs = self.repo_root.join(&norm);
            if is_likely_binary(&abs) {
                let len = std::fs::metadata(&abs).map(|m| m.len()).unwrap_or(0);
                return Ok(format!("[Tệp nhị phân mới — {len} byte]"));
            }
            let bytes = std::fs::read(&abs)?;
            let capped = &bytes[..bytes.len().min(128 * 1024)];
            let text = String::from_utf8_lossy(capped);
            let lines: Vec<&str> = text.lines().collect();
            let mut buf = format!("--- /dev/null\n+++ b/{norm}\n@@ -0,0 +1,{} @@\n", lines.len());
            for l in lines {
                buf.push('+');
                buf.push_str(l);
                buf.push('\n');
            }
            if bytes.len() > 128 * 1024 {
                buf.push_str("\n... (đã rút gọn tệp > 128 KB)\n");
            }
            buf
        } else {
            let d = self
                .run_git(&["diff", "--no-color", "HEAD", "--", &norm], None)
                .or_else(|_| self.run_git(&["diff", "--no-color", "--cached", "--", &norm], None))
                .or_else(|_| self.run_git(&["diff", "--no-color", "--", &norm], None))?;
            if d.trim().is_empty() {
                // Fallback for staged-new files on an empty repo without HEAD
                let abs = self.repo_root.join(&norm);
                if abs.is_file() && !is_likely_binary(&abs) {
                    let text = std::fs::read_to_string(&abs).unwrap_or_default();
                    let lines: Vec<&str> = text.lines().take(500).collect();
                    let mut buf =
                        format!("--- /dev/null\n+++ b/{norm}\n@@ -0,0 +1,{} @@\n", lines.len());
                    for l in lines {
                        buf.push('+');
                        buf.push_str(l);
                        buf.push('\n');
                    }
                    buf
                } else {
                    "[Không có khác biệt văn bản — có thể là tệp nhị phân hoặc chỉ đổi quyền]".into()
                }
            } else {
                d
            }
        };
        if out.len() > 160 * 1024 {
            Ok(format!(
                "{}\n... (đã rút gọn diff > 160 KB)\n",
                &out[..out.floor_char_boundary(160 * 1024)]
            ))
        } else {
            Ok(out)
        }
    }

    /// List every file changed between `origin/<branch>` and local `HEAD` (both ahead & behind).
    pub fn list_remote_changed_files(&self) -> Vec<RemoteChangedFile> {
        let mut out = Vec::new();
        for (direction, range) in [
            ("ahead", format!("origin/{}..HEAD", self.branch)),
            ("behind", format!("HEAD..origin/{}", self.branch)),
        ] {
            let Ok(raw) = self.run_git(&["diff", "--name-status", "--no-renames", &range], None) else {
                continue;
            };
            for line in raw.lines() {
                let mut parts = line.splitn(2, '\t');
                let Some(code) = parts.next() else { continue };
                let Some(file) = parts.next() else { continue };
                let status = match code.chars().next().unwrap_or('M') {
                    'A' => "Added",
                    'D' => "Deleted",
                    'R' => "Renamed",
                    _ => "Modified",
                };
                out.push(RemoteChangedFile {
                    path: normalize_nfc_posix(file.trim()),
                    status: status.into(),
                    direction: direction.into(),
                });
            }
        }
        out
    }

    /// Return recent Git commits strictly on the active branch (never mixes other branches).
    pub fn list_git_history(&self, limit: usize) -> Vec<GitCommitSummary> {
        let lim = limit.clamp(1, 100).to_string();
        let Ok(raw) = self.run_git(
            &[
                "log",
                &self.branch,
                &format!("-n{lim}"),
                "--format=%H%x1f%h%x1f%an%x1f%aI%x1f%s",
            ],
            None,
        ) else {
            return Vec::new();
        };
        let mut commits = Vec::new();
        for line in raw.lines() {
            let fields: Vec<&str> = line.split('\x1f').collect();
            if fields.len() < 5 {
                continue;
            }
            let oid = fields[0].to_string();
            let files = self.changed_files_in_commit(&oid).unwrap_or_default();
            commits.push(GitCommitSummary {
                oid,
                short_oid: fields[1].to_string(),
                author: fields[2].to_string(),
                utc_timestamp: fields[3].to_string(),
                subject: fields[4].to_string(),
                files,
            });
        }
        commits
    }

    /// List Owner Save Points backed by Git tags (`savepoint/<name>`).
    pub fn list_savepoints(&self) -> Vec<SavePointInfo> {
        let Ok(raw) = self.run_git(
            &[
                "for-each-ref",
                "--sort=-creatordate",
                "--format=%(refname:short)%x1f%(objectname:short)%x1f%(creatordate:iso-strict)%x1f%(subject)",
                "refs/tags/savepoint/",
            ],
            None,
        ) else {
            return Vec::new();
        };
        raw.lines()
            .filter_map(|line| {
                let f: Vec<&str> = line.split('\x1f').collect();
                if f.len() < 4 {
                    return None;
                }
                let tag = f[0].to_string();
                let name = tag.strip_prefix("savepoint/").unwrap_or(&tag).to_string();
                Some(SavePointInfo {
                    name,
                    tag,
                    oid: f[1].to_string(),
                    utc_timestamp: f[2].to_string(),
                    note: f[3].to_string(),
                })
            })
            .collect()
    }

    pub fn create_savepoint(&self, name: &str, message: &str) -> Result<SavePointInfo, GitError> {
        let clean: String = name
            .trim()
            .chars()
            .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '-' })
            .collect();
        if clean.is_empty() {
            return Err(GitError::UnsafePath("Tên mốc ổn định không hợp lệ.".into()));
        }
        let tag = format!("savepoint/{clean}");
        self.run_git(&["tag", "-a", &tag, "-m", message], None)?;
        let oid = self.run_git(&["rev-parse", "--short", &tag], None)?.trim().to_string();
        Ok(SavePointInfo {
            name: clean,
            tag,
            oid,
            utc_timestamp: String::new(),
            note: message.to_string(),
        })
    }

    /// Restore a Save Point's files as a NEW commit (never rewrites history).
    pub fn restore_savepoint(&self, name: &str) -> Result<String, GitError> {
        let tag = if name.starts_with("savepoint/") {
            name.to_string()
        } else {
            format!("savepoint/{name}")
        };
        // Check out the full tree of the tag into index + working tree cleanly without moving HEAD.
        self.run_git(&["checkout", &tag, "--", "."], None)?;
        let msg = format!("Restore save point {name}");
        self.run_git(&["commit", "-m", &msg], None)?;
        self.head_oid()
    }

    pub fn restore_file_from_origin(&self, path: &str) -> Result<(), GitError> {
        let norm = validate_repo_path(path).map_err(|e| GitError::UnsafePath(e.to_string()))?;
        let remote_ref = format!("origin/{}", self.branch);
        self.run_git(&["checkout", &remote_ref, "--", &norm], None)?;
        Ok(())
    }

    /// Stage and commit ONLY the explicitly selected paths (Selective Post).
    /// Returns the newly created commit OID.
    pub fn commit_selected(
        &self,
        paths: &[String],
        comment: &str,
        idempotency_key: &str,
    ) -> Result<String, GitError> {
        // Clear staging area cleanly (never touches working tree!).
        let _ = self.run_git(&["reset", "--mixed", "HEAD"], None);

        for p in paths {
            let norm = validate_repo_path(p).map_err(|e| GitError::UnsafePath(e.to_string()))?;
            self.run_git(&["add", "-A", "--", &norm], None)?;
        }

        let msg = format!("{}\n\nMeiGit-Idempotency: {}", comment.trim(), idempotency_key);
        self.run_git(&["commit", "-m", &msg], None)?;
        self.head_oid()
    }

    /// Push fast-forward only. Force-push is intentionally impossible via this API.
    pub fn push_fast_forward(&self, auth_header: Option<&str>) -> Result<(), GitError> {
        let refspec = format!("HEAD:refs/heads/{}", self.branch);
        self.run_git(&["push", "origin", &refspec], auth_header)?;
        Ok(())
    }

    /// Push up to a specific commit OID fast-forward only (no force-push).
    pub fn push_single_commit(
        &self,
        commit_oid: &str,
        auth_header: Option<&str>,
    ) -> Result<(), GitError> {
        let oid = commit_oid.trim();
        if oid.is_empty() || !oid.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(GitError::UnsafePath("Mã commit không hợp lệ.".into()));
        }
        let refspec = format!("{oid}:refs/heads/{}", self.branch);
        self.run_git(&["push", "origin", &refspec], auth_header)?;
        Ok(())
    }

    pub fn fetch_origin(&self, auth_header: Option<&str>) -> Result<(), GitError> {
        self.run_git(&["fetch", "origin", &self.branch], auth_header)?;
        Ok(())
    }

    pub fn count_behind_origin(&self) -> Result<u32, GitError> {
        let range = format!("HEAD..origin/{}", self.branch);
        let out = self.run_git(&["rev-list", "--count", &range], None)?;
        Ok(out.trim().parse::<u32>().unwrap_or(0))
    }

    /// Compare local HEAD against `origin/<branch>` (attempts a fetch first).
    pub fn compare_with_origin(&self, auth_header: Option<&str>) -> BranchSyncStatus {
        let _ = self.fetch_origin(auth_header);
        let range = format!("HEAD...origin/{}", self.branch);
        let Ok(counts) = self.run_git(&["rev-list", "--left-right", "--count", &range], None) else {
            return BranchSyncStatus::default();
        };
        let mut parts = counts.split_whitespace();
        let ahead = parts.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
        let behind = parts.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
        let unpushed_commits = if ahead > 0 {
            let log_range = format!("origin/{}..HEAD", self.branch);
            self.run_git(&["log", "--oneline", "--reverse", "-n", "20", &log_range], None)
                .map(|s| s.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        BranchSyncStatus {
            ahead,
            behind,
            unpushed_commits,
        }
    }

    /// Fast-forward local branch to `origin/<branch>` without touching unrelated dirty files
    /// (caller backs up and restores overlapping dirty files via BackupVault).
    pub fn merge_fast_forward_only(&self) -> Result<(), GitError> {
        let target = format!("origin/{}", self.branch);
        self.run_git(&["merge", "--ff-only", &target], None)?;
        Ok(())
    }

    /// Safely merge `origin/<branch>` into local HEAD (`--no-ff --no-edit`).
    /// If conflicts happen, returns `MergeConflict(files)` and cleanly aborts so the
    /// working tree is never left stuck in a broken half-merged state.
    pub fn merge_no_ff(&self) -> Result<(), GitError> {
        let target = format!("origin/{}", self.branch);
        match self.run_git(&["merge", "--no-ff", "--no-edit", &target], None) {
            Ok(_) => Ok(()),
            Err(e) => {
                let conflicts = self.conflicted_files().unwrap_or_default();
                let _ = self.run_git(&["merge", "--abort"], None);
                if !conflicts.is_empty() {
                    Err(GitError::MergeConflict(conflicts))
                } else {
                    Err(e)
                }
            }
        }
    }

    /// Owner-only safe overwrite: saves a local backup branch pointing at the current
    /// `origin/<branch>` commit, then pushes `HEAD` using `--force-with-lease`.
    pub fn overwrite_remote_with_lease(
        &self,
        backup_branch_name: &str,
        auth_header: Option<&str>,
    ) -> Result<String, GitError> {
        let remote_ref = format!("origin/{}", self.branch);
        let _ = self.run_git(&["branch", "-f", backup_branch_name, &remote_ref], None);
        let refspec = format!("HEAD:refs/heads/{}", self.branch);
        self.run_git(&["push", "--force-with-lease", "origin", &refspec], auth_header)?;
        Ok(backup_branch_name.to_string())
    }

    /// Restore specific paths back to HEAD (used by "Restore Protected Files" after backup).
    pub fn restore_paths_to_head(&self, paths: &[String]) -> Result<(), GitError> {
        for p in paths {
            let norm = validate_repo_path(p).map_err(|e| GitError::UnsafePath(e.to_string()))?;
            let tracked = self
                .run_git(&["ls-files", "--error-unmatch", "--", &norm], None)
                .is_ok();
            if tracked {
                self.run_git(&["checkout", "HEAD", "--", &norm], None)?;
            } else {
                let abs = self.repo_root.join(&norm);
                if abs.exists() && abs.is_file() {
                    std::fs::remove_file(abs)?;
                }
            }
        }
        Ok(())
    }

    /// Revert a specific commit cleanly as a NEW commit (never rewrites history).
    pub fn revert_commit_new(&self, commit_oid: &str, message: &str) -> Result<String, GitError> {
        self.run_git(&["revert", "--no-edit", "--no-commit", commit_oid], None)
            .map_err(|e| match e {
                GitError::CommandFailed { stderr, .. } if stderr.to_lowercase().contains("conflict") => {
                    GitError::MergeConflict(self.conflicted_files().unwrap_or_default())
                }
                other => other,
            })?;
        self.run_git(&["commit", "-m", message], None)?;
        self.head_oid()
    }

    pub fn conflicted_files(&self) -> Result<Vec<String>, GitError> {
        let out = self.run_git(&["diff", "--name-only", "--diff-filter=U"], None)?;
        Ok(out
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(normalize_nfc_posix)
            .collect())
    }

    pub fn abort_revert_if_active(&self) {
        let _ = self.run_git(&["revert", "--abort"], None);
    }

    /// Read commits between two refs touching a set of paths (used for undo conflict detection).
    pub fn commits_touching_paths_since(
        &self,
        since_oid: &str,
        paths: &[String],
    ) -> Result<Vec<String>, GitError> {
        let range = format!("{since_oid}..HEAD");
        let mut args = vec!["log", "--format=%H", &range, "--"];
        let refs: Vec<&str> = paths.iter().map(|s| s.as_str()).collect();
        args.extend(refs);
        let out = self.run_git(&args, None)?;
        Ok(out
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect())
    }

    pub fn changed_files_in_commit(&self, commit_oid: &str) -> Result<Vec<String>, GitError> {
        let out = self.run_git(
            &["diff-tree", "--no-commit-id", "--name-only", "-r", commit_oid],
            None,
        )?;
        Ok(out
            .lines()
            .map(|l| normalize_nfc_posix(l.trim()))
            .filter(|l| !l.is_empty())
            .collect())
    }
}

fn is_likely_binary(path: &Path) -> bool {
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    use std::io::Read;
    let mut buf = [0u8; 512];
    let n = f.read(&mut buf).unwrap_or(0);
    buf[..n].contains(&0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use meigit_domain::models::Role;
    use meigit_domain::rules::SyncRulesFile;
    use std::fs;
    use tempfile::tempdir;

    fn init_bare_and_clone() -> (tempfile::TempDir, tempfile::TempDir, GitClient) {
        let bare = tempdir().unwrap();
        let work = tempdir().unwrap();
        Command::new("git")
            .args(["init", "--bare", "-b", "main"])
            .current_dir(bare.path())
            .output()
            .unwrap();
        let client = GitClient::clone_repo(
            &format!("file://{}", bare.path().display()),
            work.path(),
            "main",
            None,
        )
        .unwrap();
        client.set_identity("Owner", "owner@example.com").unwrap();
        (bare, work, client)
    }

    #[test]
    fn selective_post_and_revert_against_bare_repo() {
        let (_bare, work, client) = init_bare_and_clone();
        fs::create_dir_all(work.path().join("Models/Combat")).unwrap();
        fs::create_dir_all(work.path().join("Visual")).unwrap();
        fs::write(work.path().join("Models/Combat/a.rs"), "pub fn a() {}\n").unwrap();
        fs::write(work.path().join("Visual/logo.txt"), "safe").unwrap();

        let rules = CompiledRules::compile(SyncRulesFile::new_default(
            "p1",
            "Demo",
            "Owner",
            "2026-12-24T00:00:00Z",
        ))
        .unwrap();
        let oid1 = client
            .commit_selected(
                &["Models/Combat/a.rs".into(), "Visual/logo.txt".into()],
                "init",
                "k1",
            )
            .unwrap();
        client.push_fast_forward(None).unwrap();

        // Modify both Combat and Visual; Collaborator scan must block Visual.
        fs::write(work.path().join("Models/Combat/a.rs"), "pub fn a() { 1 }\n").unwrap();
        fs::write(work.path().join("Visual/logo.txt"), "tampered").unwrap();

        let changes = client.scan_changes(&rules, "minh", Role::Collaborator).unwrap();
        assert_eq!(changes.len(), 2);
        assert!(changes.iter().any(|c| c.path == "Visual/logo.txt" && c.rule_blocked));
        assert!(changes
            .iter()
            .any(|c| c.path == "Models/Combat/a.rs" && !c.rule_blocked));

        // Restore protected file only, keep Combat edit.
        client
            .restore_paths_to_head(&["Visual/logo.txt".into()])
            .unwrap();
        assert_eq!(
            fs::read_to_string(work.path().join("Visual/logo.txt")).unwrap(),
            "safe"
        );

        let oid2 = client
            .commit_selected(&["Models/Combat/a.rs".into()], "update combat", "k2")
            .unwrap();
        client.push_fast_forward(None).unwrap();
        assert_ne!(oid1, oid2);

        // Non-destructive revert creates a new commit restoring old content.
        let oid3 = client.revert_commit_new(&oid2, "Undo update combat").unwrap();
        assert_ne!(oid2, oid3);
        assert_eq!(
            fs::read_to_string(work.path().join("Models/Combat/a.rs")).unwrap(),
            "pub fn a() {}\n"
        );
    }
}
