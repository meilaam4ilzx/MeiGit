use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Component, Path};
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshProfile {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub user: String,
    #[serde(default = "default_root_dir")]
    pub root_dir: String,
    #[serde(default)]
    pub key_path: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub remember: bool,
    /// Passed only at runtime (never serialized to `ssh-profile.json`).
    #[serde(default, skip_serializing)]
    pub password: Option<String>,
}

fn default_port() -> u16 {
    22
}

fn default_root_dir() -> String {
    "~".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshProjectEntry {
    pub name: String,
    pub path: String,
    pub is_git: bool,
    #[serde(default)]
    pub runnable: bool,
    #[serde(default)]
    pub start_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshStatusFile {
    pub code: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshCommitEntry {
    pub short_oid: String,
    pub author: String,
    pub date: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshCommandResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshBackupEntry {
    pub name: String,
    pub size_bytes: u64,
    pub modified: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshActivityEntry {
    pub ts: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    #[serde(default)]
    pub project: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub commit_oid: String,
    #[serde(default)]
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshFileWithMtime {
    pub content: String,
    pub mtime: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshWriteResult {
    pub ok: bool,
    pub conflict: bool,
    pub current_mtime: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshSearchHit {
    pub path: String,
    pub line: usize,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshPresenceEntry {
    pub actor: String,
    pub file: String,
    pub ts_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshProcessEntry {
    pub pid: u32,
    pub cpu: String,
    pub mem: String,
    pub etime: String,
    pub cwd: String,
    pub cmd: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshServerMetrics {
    pub uptime: String,
    pub node_version: String,
    pub cpu_pct: f64,
    pub mem_used_mb: u64,
    pub mem_total_mb: u64,
    pub disk_used_gb: f64,
    pub disk_total_gb: f64,
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshMemberLogin {
    pub ts: String,
    pub actor: String,
    pub ssh_user: String,
    pub os: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshRichCommit {
    pub oid: String,
    pub short_oid: String,
    pub author: String,
    pub date: String,
    pub subject: String,
    pub files_changed: usize,
    pub insertions: usize,
    pub deletions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshCommitFile {
    pub status: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshCommitDetail {
    pub oid: String,
    pub short_oid: String,
    pub author: String,
    pub date: String,
    pub subject: String,
    pub body: String,
    pub files: Vec<SshCommitFile>,
    pub diff: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshBranchesInfo {
    pub current: String,
    pub branches: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshTagEntry {
    pub name: String,
    pub date: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshStashEntry {
    pub index: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshBlameLine {
    pub line: usize,
    pub short_oid: String,
    pub author: String,
    pub date: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshIssueComment {
    pub author: String,
    pub ts: String,
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshIssueEntry {
    pub id: u64,
    pub title: String,
    pub body: String,
    pub label: String,
    pub status: String,
    pub assignee: String,
    pub author: String,
    pub ts: String,
    #[serde(default)]
    pub comments: Vec<SshIssueComment>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshCommitComment {
    pub oid: String,
    pub author: String,
    pub ts: String,
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SshProjectRules {
    #[serde(default)]
    pub locked_paths: Vec<String>,
    #[serde(default)]
    pub webhook_url: String,
    #[serde(default)]
    pub webhook_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshEnvPair {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshSyncRunResult {
    pub mirror_dir: String,
    pub launched_with: String,
}

fn shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn validate_profile(profile: &SshProfile) -> Result<(), String> {
    if profile.host.trim().is_empty() {
        return Err("Vui lòng nhập Host/IP của VPS.".into());
    }
    if profile.user.trim().is_empty() {
        return Err("Vui lòng nhập tên user SSH.".into());
    }
    if profile.port == 0 {
        return Err("Port SSH không hợp lệ.".into());
    }
    Ok(())
}

fn validate_rel_path(rel_path: &str) -> Result<String, String> {
    let cleaned = rel_path.trim().replace('\\', "/");
    if cleaned.is_empty() || cleaned.contains('\0') {
        return Err("Đường dẫn tệp không hợp lệ.".into());
    }
    let p = Path::new(&cleaned);
    if p.is_absolute() {
        return Err("Chỉ cho phép đường dẫn tương đối bên trong project.".into());
    }
    for c in p.components() {
        if matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)) {
            return Err("Không cho phép đường dẫn vượt ra ngoài thư mục project.".into());
        }
    }
    Ok(cleaned)
}

fn ensure_askpass_script() -> Result<std::path::PathBuf, String> {
    #[cfg(windows)]
    {
        let p = std::env::temp_dir().join("meigit-askpass.cmd");
        // Use PowerShell to print the env var verbatim so cmd.exe never strips ^, &, |, %, or !.
        let content = "@echo off\r\npowershell.exe -NoProfile -NonInteractive -Command \"[Console]::Out.WriteLine($env:MEIGIT_SSH_PASS)\"\r\n";
        std::fs::write(&p, content).map_err(|e| format!("Không tạo được askpass script: {e}"))?;
        Ok(p)
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let p = std::env::temp_dir().join("meigit-askpass.sh");
        let content = "#!/bin/sh\nprintf '%s\\n' \"$MEIGIT_SSH_PASS\"\n";
        std::fs::write(&p, content).map_err(|e| format!("Không tạo được askpass script: {e}"))?;
        let mut perms = std::fs::metadata(&p)
            .map_err(|e| e.to_string())?
            .permissions();
        perms.set_mode(0o700);
        std::fs::set_permissions(&p, perms).map_err(|e| e.to_string())?;
        Ok(p)
    }
}

#[cfg(unix)]
fn control_socket_path(profile: &SshProfile) -> Option<std::path::PathBuf> {
    let dir = std::env::temp_dir().join("meigit-ssh");
    std::fs::create_dir_all(&dir).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    let key = format!("{}@{}:{}", profile.user.trim(), profile.host.trim(), profile.port);
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in key.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    Some(dir.join(format!("c-{hash:016x}")))
}

fn build_ssh_cmd(profile: &SshProfile, remote_cmd: &str) -> Result<Command, String> {
    let mut cmd = Command::new("ssh");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let has_pass = profile
        .password
        .as_deref()
        .is_some_and(|p| !p.is_empty());

    if has_pass {
        let askpass = ensure_askpass_script()?;
        cmd.env("SSH_ASKPASS", &askpass)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("MEIGIT_SSH_PASS", profile.password.as_deref().unwrap_or(""));
        if std::env::var_os("DISPLAY").is_none() {
            cmd.env("DISPLAY", ":0");
        }
        cmd.arg("-o").arg("NumberOfPasswordPrompts=1");
        cmd.arg("-o").arg("PubkeyAuthentication=no");
    } else {
        cmd.arg("-o").arg("BatchMode=yes");
    }

    #[cfg(unix)]
    if let Some(sock) = control_socket_path(profile) {
        cmd.arg("-o")
            .arg("ControlMaster=auto")
            .arg("-o")
            .arg(format!("ControlPath={}", sock.display()))
            .arg("-o")
            .arg("ControlPersist=120");
    }

    cmd.arg("-o")
        .arg("ConnectTimeout=10")
        .arg("-o")
        .arg("StrictHostKeyChecking=accept-new")
        .arg("-p")
        .arg(profile.port.to_string());
    if let Some(ref kp) = profile.key_path {
        let trimmed = kp.trim();
        if !trimmed.is_empty() && !has_pass {
            cmd.arg("-i").arg(trimmed);
        }
    }
    cmd.arg(format!("{}@{}", profile.user.trim(), profile.host.trim()))
        .arg(remote_cmd);
    Ok(cmd)
}

fn run_ssh(profile: &SshProfile, remote_cmd: &str) -> Result<SshCommandResult, String> {
    validate_profile(profile)?;
    let output = build_ssh_cmd(profile, remote_cmd)?
        .output()
        .map_err(|e| format!("Không chạy được lệnh ssh trên máy: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let exit_code = output.status.code().unwrap_or(-1);
    Ok(SshCommandResult {
        exit_code,
        stdout,
        stderr,
    })
}

fn run_ssh_stdin(profile: &SshProfile, remote_cmd: &str, input: &[u8]) -> Result<(), String> {
    validate_profile(profile)?;
    let mut child = build_ssh_cmd(profile, remote_cmd)?
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Không chạy được lệnh ssh: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input)
            .map_err(|e| format!("Lỗi gửi dữ liệu lên VPS: {e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("Lỗi đợi SSH hoàn tất: {e}"))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if err.is_empty() {
            format!("Lệnh SSH thất bại (mã {}).", output.status.code().unwrap_or(-1))
        } else {
            err
        });
    }
    Ok(())
}

pub fn load_ssh_profile(path: &Path) -> Option<SshProfile> {
    let data = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&data).ok()
}

pub fn save_ssh_profile(path: &Path, profile: &SshProfile) -> Result<(), String> {
    let json = serde_json::to_string_pretty(profile).map_err(|e| e.to_string())?;
    meigit_platform::atomic_write_bytes(path, json.as_bytes()).map_err(|e| e.to_string())
}

pub fn ssh_list_projects(profile: &SshProfile) -> Result<Vec<SshProjectEntry>, String> {
    let raw_root = profile.root_dir.trim();
    let root_expr = if raw_root.is_empty() || raw_root == "~" {
        "\"$HOME\"".to_string()
    } else if let Some(rest) = raw_root.strip_prefix("~/") {
        format!("\"$HOME\"/{}", shell_quote(rest))
    } else {
        shell_quote(raw_root)
    };
    let script = format!(
        "ROOT={root_expr}; if [ ! -d \"$ROOT\" ]; then echo \"MISSING_ROOT\"; exit 2; fi; \
         for d in \"$ROOT\"/*; do [ -d \"$d\" ] || continue; \
         name=$(basename \"$d\"); \
         if [ -d \"$d/.git\" ]; then g=1; else g=0; fi; \
         run=0; hint=''; \
         if [ -f \"$d/start.sh\" ]; then run=1; hint='sh start.sh'; \
         elif [ -f \"$d/run.sh\" ]; then run=1; hint='sh run.sh'; \
         elif [ -f \"$d/package.json\" ]; then \
           if grep -q '\"start\"' \"$d/package.json\" 2>/dev/null; then run=1; hint='npm run start'; \
           elif grep -q '\"dev\"' \"$d/package.json\" 2>/dev/null; then run=1; hint='npm run dev'; fi; \
         elif [ -f \"$d/main.py\" ]; then run=1; hint='python3 main.py'; \
         elif [ -f \"$d/app.py\" ]; then run=1; hint='python3 app.py'; \
         elif [ -f \"$d/bot.py\" ]; then run=1; hint='python3 bot.py'; \
         elif [ -f \"$d/server.py\" ]; then run=1; hint='python3 server.py'; \
         elif [ -f \"$d/server.js\" ]; then run=1; hint='node server.js'; \
         elif [ -f \"$d/index.js\" ]; then run=1; hint='node index.js'; \
         elif [ -f \"$d/Cargo.toml\" ]; then run=1; hint='cargo run'; \
         elif [ -f \"$d/go.mod\" ]; then run=1; hint='go run .'; \
         elif [ -f \"$d/docker-compose.yml\" ] || [ -f \"$d/compose.yml\" ]; then run=1; hint='docker compose up -d'; \
         fi; \
         printf '%s\\t%s\\t%s\\t%s\\t%s\\n' \"$name\" \"$d\" \"$g\" \"$run\" \"$hint\"; done"
    );
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 {
        let msg = res.stderr.trim();
        if res.stdout.contains("MISSING_ROOT") {
            return Err(format!("Không tìm thấy thư mục '{}' trên VPS.", profile.root_dir));
        }
        return Err(if msg.is_empty() {
            "Kết nối SSH thất bại. Hãy kiểm tra host, user và SSH key.".into()
        } else {
            msg.to_string()
        });
    }
    let mut entries = Vec::new();
    for line in res.stdout.lines() {
        let mut parts = line.splitn(5, '\t');
        if let (Some(name), Some(path), Some(g)) = (parts.next(), parts.next(), parts.next()) {
            let run = parts.next().map(|s| s.trim() == "1").unwrap_or(false);
            let hint = parts
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            if !name.trim().is_empty() {
                entries.push(SshProjectEntry {
                    name: name.to_string(),
                    path: path.to_string(),
                    is_git: g.trim() == "1",
                    runnable: run,
                    start_hint: hint,
                });
            }
        }
    }
    entries.sort_by(|a, b| {
        b.runnable
            .cmp(&a.runnable)
            .then_with(|| b.is_git.cmp(&a.is_git))
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(entries)
}

pub fn ssh_list_files(profile: &SshProfile, project_path: &str) -> Result<Vec<String>, String> {
    let qp = shell_quote(project_path.trim());
    let script = format!(
        "cd {qp} && find . -maxdepth 5 -type f \
         -not -path './.git/*' \
         -not -path '*/node_modules/*' \
         -not -path '*/target/*' \
         -not -path '*/.gradle/*' \
         -not -path '*/build/*' \
         -not -path '*/dist/*' \
         | sed 's|^\\./||' | sort | head -n 600"
    );
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 {
        return Err(res.stderr.trim().to_string());
    }
    Ok(res
        .stdout
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect())
}

pub fn ssh_read_file(
    profile: &SshProfile,
    project_path: &str,
    rel_path: &str,
) -> Result<String, String> {
    let norm = validate_rel_path(rel_path)?;
    let full = format!("{}/{}", project_path.trim_end_matches('/'), norm);
    let qfull = shell_quote(&full);
    let script = format!(
        "if [ ! -f {qfull} ]; then echo 'FILE_NOT_FOUND' >&2; exit 3; fi; \
         SIZE=$(wc -c < {qfull}); if [ \"$SIZE\" -gt 524288 ]; then echo 'FILE_TOO_LARGE' >&2; exit 4; fi; \
         cat {qfull}"
    );
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 {
        let err = res.stderr.trim();
        if err.contains("FILE_TOO_LARGE") {
            return Err("Tệp lớn hơn 512 KB — tạm không mở trực tiếp trong trình sửa nhanh.".into());
        }
        return Err(if err.is_empty() {
            "Không đọc được tệp trên VPS.".into()
        } else {
            err.to_string()
        });
    }
    Ok(res.stdout)
}

pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars).collect();
    out.push_str("\n… (đã cắt bớt)");
    out
}

pub fn ssh_write_file(
    profile: &SshProfile,
    project_path: &str,
    rel_path: &str,
    content: &str,
) -> Result<(), String> {
    let _ = ssh_write_file_with_source(profile, project_path, rel_path, content, "app")?;
    Ok(())
}

pub fn ssh_write_file_with_source(
    profile: &SshProfile,
    project_path: &str,
    rel_path: &str,
    content: &str,
    source: &str,
) -> Result<String, String> {
    let norm = validate_rel_path(rel_path)?;
    let full = format!("{}/{}", project_path.trim_end_matches('/'), norm);
    let qfull = shell_quote(&full);
    let chk = run_ssh(profile, &format!("test -f {qfull} && echo 1 || echo 0")).ok();
    let existed = chk
        .as_ref()
        .map(|r| r.stdout.trim() == "1")
        .unwrap_or(true);
    let parent = Path::new(&full)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| project_path.to_string());
    let qparent = shell_quote(&parent);
    let script = format!("mkdir -p {qparent} && cat > {qfull}");
    run_ssh_stdin(profile, &script, content.as_bytes())?;
    let action = if existed { "save" } else { "add" };
    let msg = if source == "mcp" {
        format!("[MCP] {action}: {norm} ({})", actor_name(profile))
    } else {
        format!("{action}: {norm}")
    };
    let oid = ssh_git_commit_file(profile, project_path, &norm, &msg).unwrap_or_default();
    let lines = content.lines().count();
    let bytes = content.len();
    let detail = if source == "mcp" {
        format!(
            "AI: {}\nThao tác: {} tệp `{norm}` ({lines} dòng, {bytes} bytes)",
            actor_name(profile),
            if existed { "cập nhật" } else { "tạo mới" }
        )
    } else {
        String::new()
    };
    let _ = append_activity_full(profile, project_path, action, &norm, &detail, &oid, source);
    Ok(oid)
}

pub fn ssh_git_status(
    profile: &SshProfile,
    project_path: &str,
) -> Result<Vec<SshStatusFile>, String> {
    let qp = shell_quote(project_path.trim());
    let script = format!("cd {qp} && git status --porcelain 2>&1");
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 {
        return Err(format!("Không đọc được git status trên VPS: {}", res.stdout.trim()));
    }
    let mut out = Vec::new();
    for line in res.stdout.lines() {
        if line.len() < 4 {
            continue;
        }
        let code = line[..2].trim().to_string();
        let path = line[3..].trim().to_string();
        out.push(SshStatusFile { code, path });
    }
    Ok(out)
}

pub fn ssh_git_log(
    profile: &SshProfile,
    project_path: &str,
) -> Result<Vec<SshCommitEntry>, String> {
    let qp = shell_quote(project_path.trim());
    let script = format!(
        "cd {qp} && git log -n 30 --format='%h%x09%an%x09%ad%x09%s' --date=short 2>&1"
    );
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 {
        return Err(format!("Không đọc được git log trên VPS: {}", res.stdout.trim()));
    }
    let mut out = Vec::new();
    for line in res.stdout.lines() {
        let mut parts = line.splitn(4, '\t');
        if let (Some(short_oid), Some(author), Some(date), Some(message)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        {
            out.push(SshCommitEntry {
                short_oid: short_oid.to_string(),
                author: author.to_string(),
                date: date.to_string(),
                message: message.to_string(),
            });
        }
    }
    Ok(out)
}

pub fn ssh_run_command(
    profile: &SshProfile,
    project_path: &str,
    command: &str,
) -> Result<SshCommandResult, String> {
    if command.trim().is_empty() {
        return Err("Vui lòng nhập lệnh cần chạy trên VPS.".into());
    }
    let qp = shell_quote(project_path.trim());
    let script = format!("cd {qp} && {command}");
    run_ssh(profile, &script)
}

pub fn ssh_git_diff(
    profile: &SshProfile,
    project_path: &str,
    rel_path: &str,
) -> Result<String, String> {
    let norm = validate_rel_path(rel_path)?;
    let qp = shell_quote(project_path.trim());
    let qf = shell_quote(&norm);
    let script = format!(
        "cd {qp} && \
         OUT=$(git diff -- {qf} 2>/dev/null); \
         if [ -z \"$OUT\" ]; then OUT=$(git diff --cached -- {qf} 2>/dev/null); fi; \
         if [ -z \"$OUT\" ] && [ -f {qf} ]; then \
           if git ls-files --error-unmatch -- {qf} >/dev/null 2>&1; then \
             echo 'Không có thay đổi so với HEAD.'; \
           else \
             echo \"--- /dev/null\"; \
             echo \"+++ b/{norm}\"; \
             sed 's/^/+/' {qf} | head -n 400; \
           fi; \
         else \
           printf '%s\\n' \"$OUT\"; \
         fi"
    );
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 && res.stdout.trim().is_empty() {
        return Err(res.stderr.trim().to_string());
    }
    Ok(res.stdout)
}

fn sanitize_backup_token(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "snapshot".to_string()
    } else {
        trimmed.chars().take(32).collect()
    }
}

fn validate_backup_name(name: &str) -> Result<String, String> {
    let t = name.trim();
    if t.is_empty() || t.contains('/') || t.contains('\\') || t.contains("..") || t.contains('\0') {
        return Err("Tên bản backup không hợp lệ.".into());
    }
    if !t.ends_with(".tar.gz") {
        return Err("Định dạng backup phải là .tar.gz.".into());
    }
    Ok(t.to_string())
}

pub fn ssh_backup_list(
    profile: &SshProfile,
    project_path: &str,
) -> Result<Vec<SshBackupEntry>, String> {
    let qp = shell_quote(project_path.trim());
    let script = format!(
        "DIR={qp}/.meigit-backups; if [ ! -d \"$DIR\" ]; then exit 0; fi; \
         cd \"$DIR\" && for f in *.tar.gz; do [ -f \"$f\" ] || continue; \
         sz=$(wc -c < \"$f\" | tr -d ' '); \
         dt=$(date -r \"$f\" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo ''); \
         printf '%s\\t%s\\t%s\\n' \"$f\" \"$sz\" \"$dt\"; done | sort -r"
    );
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 {
        return Err(res.stderr.trim().to_string());
    }
    let mut out = Vec::new();
    for line in res.stdout.lines() {
        let mut parts = line.splitn(3, '\t');
        if let (Some(name), Some(sz), Some(dt)) = (parts.next(), parts.next(), parts.next()) {
            out.push(SshBackupEntry {
                name: name.to_string(),
                size_bytes: sz.trim().parse().unwrap_or(0),
                modified: dt.trim().to_string(),
            });
        }
    }
    Ok(out)
}

pub fn ssh_backup_create(
    profile: &SshProfile,
    project_path: &str,
    label: Option<&str>,
) -> Result<String, String> {
    let tok = sanitize_backup_token(label.unwrap_or("snapshot"));
    let qtok = shell_quote(&tok);
    let qp = shell_quote(project_path.trim());
    let script = format!(
        "cd {qp} && mkdir -p .meigit-backups && \
         TS=$(date -u '+%Y%m%d-%H%M%S') && \
         FILE=\".meigit-backups/${{TS}}-{qtok}.tar.gz\" && \
         tar -czf \"$FILE\" \
           --exclude='.git' \
           --exclude='.meigit-backups' \
           --exclude='node_modules' \
           --exclude='target' \
           --exclude='build' \
           --exclude='dist' \
           . && basename \"$FILE\""
    );
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 {
        return Err(if res.stderr.trim().is_empty() {
            "Không tạo được backup trên VPS.".into()
        } else {
            res.stderr.trim().to_string()
        });
    }
    let name = res.stdout.trim().to_string();
    let _ = append_activity(profile, project_path, "backup", &name);
    Ok(name)
}

pub fn ssh_backup_restore(
    profile: &SshProfile,
    project_path: &str,
    archive_name: &str,
) -> Result<(), String> {
    let valid = validate_backup_name(archive_name)?;
    let qp = shell_quote(project_path.trim());
    let qa = shell_quote(&valid);
    let script = format!(
        "cd {qp} && test -f \".meigit-backups/{qa}\" && tar -xzf \".meigit-backups/{qa}\" -C ."
    );
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 {
        return Err(if res.stderr.trim().is_empty() {
            "Không khôi phục được backup.".into()
        } else {
            res.stderr.trim().to_string()
        });
    }
    let _ = append_activity(profile, project_path, "restore", &valid);
    Ok(())
}

fn actor_name(profile: &SshProfile) -> String {
    profile
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| profile.user.trim())
        .to_string()
}

pub fn append_global_mcp_activity(
    profile: &SshProfile,
    action: &str,
    target: &str,
    detail: &str,
) -> Result<(), String> {
    let entry = SshActivityEntry {
        ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        actor: actor_name(profile),
        action: action.to_string(),
        target: target.to_string(),
        project: "VPS".to_string(),
        detail: truncate_chars(detail, 4500),
        commit_oid: String::new(),
        source: "mcp".to_string(),
    };
    let line = format!(
        "{}\n",
        serde_json::to_string(&entry).map_err(|e| e.to_string())?
    );
    run_ssh_stdin(profile, "cat >> ~/.meigit-mcp.jsonl", line.as_bytes())
}

pub fn append_activity_full(
    profile: &SshProfile,
    project_path: &str,
    action: &str,
    target: &str,
    detail: &str,
    commit_oid: &str,
    source: &str,
) -> Result<(), String> {
    let pp = project_path.trim();
    if pp.is_empty() {
        return append_global_mcp_activity(profile, action, target, detail);
    }
    let entry = SshActivityEntry {
        ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        actor: actor_name(profile),
        action: action.to_string(),
        target: target.to_string(),
        project: Path::new(pp)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| pp.to_string()),
        detail: truncate_chars(detail, 4500),
        commit_oid: commit_oid.trim().to_string(),
        source: source.trim().to_string(),
    };
    let line = format!(
        "{}\n",
        serde_json::to_string(&entry).map_err(|e| e.to_string())?
    );
    let qp = shell_quote(pp);
    let script = format!("mkdir -p {qp}/.meigit-backups && cat >> {qp}/.meigit-backups/activity.jsonl");
    run_ssh_stdin(profile, &script, line.as_bytes())
}

pub fn append_activity(
    profile: &SshProfile,
    project_path: &str,
    action: &str,
    target: &str,
) -> Result<(), String> {
    append_activity_full(profile, project_path, action, target, "", "", "")
}

pub fn ssh_activity_list(
    profile: &SshProfile,
    project_path: &str,
) -> Result<Vec<SshActivityEntry>, String> {
    let qp = shell_quote(project_path.trim());
    let script = format!(
        "if [ ! -f {qp}/.meigit-backups/activity.jsonl ]; then exit 0; fi; \
         tail -n 100 {qp}/.meigit-backups/activity.jsonl"
    );
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 {
        return Err(res.stderr.trim().to_string());
    }
    let mut out = Vec::new();
    for line in res.stdout.lines() {
        if let Ok(entry) = serde_json::from_str::<SshActivityEntry>(line.trim()) {
            out.push(entry);
        }
    }
    out.reverse();
    Ok(out)
}

pub fn ssh_read_file_with_mtime(
    profile: &SshProfile,
    project_path: &str,
    rel_path: &str,
) -> Result<SshFileWithMtime, String> {
    let norm = validate_rel_path(rel_path)?;
    let full = format!("{}/{}", project_path.trim_end_matches('/'), norm);
    let qfull = shell_quote(&full);
    let script = format!(
        "if [ ! -f {qfull} ]; then echo 'FILE_NOT_FOUND' >&2; exit 3; fi; \
         SIZE=$(wc -c < {qfull}); if [ \"$SIZE\" -gt 524288 ]; then echo 'FILE_TOO_LARGE' >&2; exit 4; fi; \
         MT=$(stat -c '%Y' {qfull} 2>/dev/null || date -r {qfull} '+%s' 2>/dev/null || echo '0'); \
         printf '%s\\n' \"$MT\"; \
         cat {qfull}"
    );
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 {
        let err = res.stderr.trim();
        if err.contains("FILE_TOO_LARGE") {
            return Err("Tệp lớn hơn 512 KB.".into());
        }
        return Err(if err.is_empty() {
            "Không đọc được tệp trên VPS.".into()
        } else {
            err.to_string()
        });
    }
    let (mtime, content) = match res.stdout.split_once('\n') {
        Some((m, c)) => (m.trim().to_string(), c.to_string()),
        None => ("0".to_string(), String::new()),
    };
    Ok(SshFileWithMtime { content, mtime })
}

pub fn ssh_write_file_checked(
    profile: &SshProfile,
    project_path: &str,
    rel_path: &str,
    content: &str,
    expected_mtime: Option<&str>,
    force: bool,
) -> Result<SshWriteResult, String> {
    let norm = validate_rel_path(rel_path)?;
    let full = format!("{}/{}", project_path.trim_end_matches('/'), norm);
    let qfull = shell_quote(&full);
    if !force {
        if let Ok(rules) = ssh_rules_get(profile, project_path) {
            if rules.locked_paths.iter().any(|lp| {
                let l = lp.trim().trim_end_matches('/');
                !l.is_empty() && (norm == l || norm.starts_with(&format!("{l}/")))
            }) {
                return Err(format!("Tệp '{norm}' đang bị khóa (Soft-Lock). Mở khóa trong Rules hoặc chọn Ghi đè."));
            }
        }
    }
    let mut existed = false;
    if !force {
        let check = format!(
            "if [ -f {qfull} ]; then stat -c '%Y' {qfull} 2>/dev/null || date -r {qfull} '+%s' 2>/dev/null || echo '0'; else echo 'MISSING'; fi"
        );
        let res = run_ssh(profile, &check)?;
        let current = res.stdout.trim().to_string();
        if current != "MISSING" {
            existed = true;
            if let Some(exp) = expected_mtime.map(str::trim).filter(|s| !s.is_empty() && *s != "0") {
                if current != "0" && current != exp {
                    return Ok(SshWriteResult {
                        ok: false,
                        conflict: true,
                        current_mtime: current,
                    });
                }
            }
        }
    } else {
        let chk = run_ssh(profile, &format!("test -f {qfull} && echo 1 || echo 0"))?;
        existed = chk.stdout.trim() == "1";
    }
    let parent = Path::new(&full)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| project_path.to_string());
    let qparent = shell_quote(&parent);
    let script = format!("mkdir -p {qparent} && cat > {qfull}");
    run_ssh_stdin(profile, &script, content.as_bytes())?;
    let mt_res = run_ssh(
        profile,
        &format!("stat -c '%Y' {qfull} 2>/dev/null || date -r {qfull} '+%s' 2>/dev/null || echo '0'"),
    )?;
    let action = if existed { "save" } else { "add" };
    let oid = ssh_git_commit_file(profile, project_path, &norm, &format!("{action}: {norm}"))
        .unwrap_or_default();
    let _ = append_activity_full(profile, project_path, action, &norm, "", &oid, "app");
    Ok(SshWriteResult {
        ok: true,
        conflict: false,
        current_mtime: mt_res.stdout.trim().to_string(),
    })
}

pub fn ssh_mkdir(
    profile: &SshProfile,
    project_path: &str,
    rel_path: &str,
) -> Result<(), String> {
    let norm = validate_rel_path(rel_path)?;
    let full = format!("{}/{}", project_path.trim_end_matches('/'), norm);
    let res = run_ssh(profile, &format!("mkdir -p {}", shell_quote(&full)))?;
    if res.exit_code != 0 {
        return Err(res.stderr.trim().to_string());
    }
    let _ = append_activity(profile, project_path, "mkdir", &norm);
    Ok(())
}

pub fn ssh_rename(
    profile: &SshProfile,
    project_path: &str,
    old_rel: &str,
    new_rel: &str,
) -> Result<(), String> {
    let old_n = validate_rel_path(old_rel)?;
    let new_n = validate_rel_path(new_rel)?;
    let old_full = format!("{}/{}", project_path.trim_end_matches('/'), old_n);
    let new_full = format!("{}/{}", project_path.trim_end_matches('/'), new_n);
    let new_parent = Path::new(&new_full)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| project_path.to_string());
    let script = format!(
        "mkdir -p {} && mv {} {}",
        shell_quote(&new_parent),
        shell_quote(&old_full),
        shell_quote(&new_full)
    );
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 {
        return Err(res.stderr.trim().to_string());
    }
    let _ = append_activity(profile, project_path, "rename", &format!("{old_n} -> {new_n}"));
    Ok(())
}

pub fn ssh_delete(
    profile: &SshProfile,
    project_path: &str,
    rel_path: &str,
) -> Result<(), String> {
    let norm = validate_rel_path(rel_path)?;
    if norm == "." || norm == "/" || norm.is_empty() {
        return Err("Không thể xóa thư mục gốc.".into());
    }
    let full = format!("{}/{}", project_path.trim_end_matches('/'), norm);
    let res = run_ssh(profile, &format!("rm -rf -- {}", shell_quote(&full)))?;
    if res.exit_code != 0 {
        return Err(res.stderr.trim().to_string());
    }
    let _ = append_activity(profile, project_path, "delete", &norm);
    Ok(())
}

pub fn ssh_copy(
    profile: &SshProfile,
    project_path: &str,
    src_rel: &str,
    dst_rel: &str,
) -> Result<(), String> {
    let src_n = validate_rel_path(src_rel)?;
    let dst_n = validate_rel_path(dst_rel)?;
    let src_full = format!("{}/{}", project_path.trim_end_matches('/'), src_n);
    let dst_full = format!("{}/{}", project_path.trim_end_matches('/'), dst_n);
    let dst_parent = Path::new(&dst_full)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| project_path.to_string());
    let script = format!(
        "mkdir -p {} && cp -r -- {} {}",
        shell_quote(&dst_parent),
        shell_quote(&src_full),
        shell_quote(&dst_full)
    );
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 {
        return Err(res.stderr.trim().to_string());
    }
    let _ = append_activity(profile, project_path, "copy", &format!("{src_n} -> {dst_n}"));
    Ok(())
}

pub fn ssh_search(
    profile: &SshProfile,
    project_path: &str,
    query: &str,
) -> Result<Vec<SshSearchHit>, String> {
    let q = query.trim();
    if q.is_empty() {
        return Ok(Vec::new());
    }
    let qp = shell_quote(project_path.trim());
    let qq = shell_quote(q);
    let script = format!(
        "cd {qp} && grep -rnI -F \
         --exclude-dir=.git --exclude-dir=node_modules --exclude-dir=target \
         --exclude-dir=build --exclude-dir=dist --exclude-dir=.meigit-backups \
         -- {qq} . 2>/dev/null | head -n 100"
    );
    let res = run_ssh(profile, &script)?;
    let mut hits = Vec::new();
    for line in res.stdout.lines() {
        let stripped = line.strip_prefix("./").unwrap_or(line);
        let mut parts = stripped.splitn(3, ':');
        if let (Some(path), Some(lno), Some(text)) = (parts.next(), parts.next(), parts.next()) {
            if let Ok(n) = lno.parse::<usize>() {
                hits.push(SshSearchHit {
                    path: path.to_string(),
                    line: n,
                    text: text.trim().chars().take(180).collect(),
                });
            }
        }
    }
    Ok(hits)
}

pub fn ssh_backup_files(
    profile: &SshProfile,
    project_path: &str,
    archive_name: &str,
) -> Result<Vec<String>, String> {
    let valid = validate_backup_name(archive_name)?;
    let qp = shell_quote(project_path.trim());
    let qa = shell_quote(&valid);
    let script = format!(
        "cd {qp} && tar -tzf \".meigit-backups/{qa}\" | sed 's|^\\./||' | grep -v '/$' | head -n 400"
    );
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 {
        return Err(res.stderr.trim().to_string());
    }
    Ok(res
        .stdout
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect())
}

pub fn ssh_backup_restore_file(
    profile: &SshProfile,
    project_path: &str,
    archive_name: &str,
    rel_path: &str,
) -> Result<(), String> {
    let valid = validate_backup_name(archive_name)?;
    let norm = validate_rel_path(rel_path)?;
    let qp = shell_quote(project_path.trim());
    let qa = shell_quote(&valid);
    let qf = shell_quote(&format!("./{norm}"));
    let qf2 = shell_quote(&norm);
    let script = format!(
        "cd {qp} && (tar -xzf \".meigit-backups/{qa}\" -C . -- {qf} 2>/dev/null || tar -xzf \".meigit-backups/{qa}\" -C . -- {qf2})"
    );
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 {
        return Err(if res.stderr.trim().is_empty() {
            "Không khôi phục được tệp từ backup.".into()
        } else {
            res.stderr.trim().to_string()
        });
    }
    let _ = append_activity(profile, project_path, "restore-file", &norm);
    Ok(())
}

pub fn ssh_presence_ping(
    profile: &SshProfile,
    project_path: &str,
    active_file: Option<&str>,
) -> Result<Vec<SshPresenceEntry>, String> {
    let actor = actor_name(profile);
    let safe_actor: String = actor
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    let file_name = format!("presence-{safe_actor}.json");
    let qp = shell_quote(project_path.trim());
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let entry = SshPresenceEntry {
        actor: actor.clone(),
        file: active_file.unwrap_or("").to_string(),
        ts_epoch: now,
    };
    let json = serde_json::to_string(&entry).map_err(|e| e.to_string())?;
    let script = format!(
        "mkdir -p {qp}/.meigit-backups && cat > {qp}/.meigit-backups/{} && \
         for f in {qp}/.meigit-backups/presence-*.json; do [ -f \"$f\" ] || continue; cat \"$f\"; echo; done",
        shell_quote(&file_name)
    );
    let _ = run_ssh_stdin(profile, &script, json.as_bytes());
    let list_res = run_ssh(
        profile,
        &format!(
            "for f in {qp}/.meigit-backups/presence-*.json; do [ -f \"$f\" ] || continue; cat \"$f\"; echo; done"
        ),
    )?;
    let mut out = Vec::new();
    for line in list_res.stdout.lines() {
        if let Ok(e) = serde_json::from_str::<SshPresenceEntry>(line.trim()) {
            // Only show teammates active in the last 60s.
            if now.saturating_sub(e.ts_epoch) <= 60 && !e.file.is_empty() {
                out.push(e);
            }
        }
    }
    Ok(out)
}

pub fn ssh_list_processes(profile: &SshProfile) -> Result<Vec<SshProcessEntry>, String> {
    let script = r#"ps -eo pid=,pcpu=,pmem=,etime=,args= | awk '
        $0 ~ /(^|[ \/])(node|npm|pnpm|yarn|python|python3|uvicorn|gunicorn|java|deno|bun|ruby|php|go|cargo|next|vite)([ ]|$)/ &&
        $0 !~ /meigit-mcp|awk|ps -eo/ {
            pid=$1; cpu=$2; mem=$3; et=$4;
            $1=$2=$3=$4="";
            sub(/^ +/, "");
            cmd=$0;
            print pid "\t" cpu "\t" mem "\t" et "\t" cmd;
        }' | head -n 60 | while IFS=$(printf '\t') read -r pid cpu mem et cmd; do
            cwd=$(readlink -f "/proc/$pid/cwd" 2>/dev/null || echo "")
            printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$pid" "$cpu" "$mem" "$et" "$cwd" "$cmd"
        done"#;
    let res = run_ssh(profile, script)?;
    if res.exit_code != 0 && res.stdout.trim().is_empty() {
        return Err(res.stderr.trim().to_string());
    }
    let mut out = Vec::new();
    for line in res.stdout.lines() {
        let mut parts = line.splitn(6, '\t');
        if let (Some(pid_s), Some(cpu), Some(mem), Some(etime), Some(cwd), Some(cmd)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) {
            if let Ok(pid) = pid_s.trim().parse::<u32>() {
                if pid > 1 {
                    out.push(SshProcessEntry {
                        pid,
                        cpu: cpu.trim().to_string(),
                        mem: mem.trim().to_string(),
                        etime: etime.trim().to_string(),
                        cwd: cwd.trim().to_string(),
                        cmd: cmd.trim().chars().take(180).collect(),
                    });
                }
            }
        }
    }
    Ok(out)
}

pub fn ssh_stop_process(profile: &SshProfile, pid: u32) -> Result<(), String> {
    if pid <= 1 {
        return Err("PID không hợp lệ.".into());
    }
    let res = run_ssh(profile, &format!("kill -TERM {pid}"))?;
    if res.exit_code != 0 {
        return Err(if res.stderr.trim().is_empty() {
            format!("Không tắt được PID {pid}.")
        } else {
            res.stderr.trim().to_string()
        });
    }
    Ok(())
}

pub fn ssh_start_process(
    profile: &SshProfile,
    project_path: &str,
    command: &str,
) -> Result<u32, String> {
    if command.trim().is_empty() {
        return Err("Vui lòng nhập lệnh chạy.".into());
    }
    let qp = shell_quote(project_path.trim());
    let script = format!(
        "cd {qp} && mkdir -p .meigit-backups && \
         nohup sh -c {} > .meigit-backups/run.log 2>&1 < /dev/null & echo $!",
        shell_quote(command.trim())
    );
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 {
        return Err(if res.stderr.trim().is_empty() {
            "Không khởi động được tiến trình.".into()
        } else {
            res.stderr.trim().to_string()
        });
    }
    let pid = res.stdout.trim().parse::<u32>().unwrap_or(0);
    let _ = append_activity(profile, project_path, "start", command.trim());
    Ok(pid)
}

pub fn ssh_server_metrics(profile: &SshProfile) -> Result<SshServerMetrics, String> {
    let script = r#"
UP=$(uptime -p 2>/dev/null | sed 's/^up //' || uptime)
NODE=$(node -v 2>/dev/null || echo 'N/A')
read -r _ u1 n1 s1 i1 w1 q1 sq1 _ < /proc/stat
sleep 0.25
read -r _ u2 n2 s2 i2 w2 q2 sq2 _ < /proc/stat
TOT1=$((u1+n1+s1+i1+w1+q1+sq1))
TOT2=$((u2+n2+s2+i2+w2+q2+sq2))
IDL1=$((i1+w1))
IDL2=$((i2+w2))
DT=$((TOT2-TOT1))
DI=$((IDL2-IDL1))
if [ "$DT" -gt 0 ]; then CPU=$(awk -v dt="$DT" -v di="$DI" 'BEGIN { printf "%.1f", (dt-di)*100/dt }'); else CPU="0.0"; fi
MEM=$(free -m | awk '/^Mem:/ { print $3 "\t" $2 }')
DISK=$(df -k / | awk 'NR==2 { printf "%.1f\t%.1f", $3/1048576, $2/1048576 }')
NET=$(awk 'NR>2 && $1 !~ /lo:/ { rx+=$2; tx+=$10 } END { printf "%.0f\t%.0f", rx, tx }' /proc/net/dev)
printf '%s\n%s\n%s\n%s\n%s\n%s\n' "$UP" "$NODE" "$CPU" "$MEM" "$DISK" "$NET"
"#;
    let res = run_ssh(profile, script)?;
    if res.exit_code != 0 && res.stdout.trim().is_empty() {
        return Err(res.stderr.trim().to_string());
    }
    let lines: Vec<&str> = res.stdout.lines().collect();
    let get = |i: usize| lines.get(i).copied().unwrap_or("").trim();
    let uptime = get(0).to_string();
    let node_version = get(1).to_string();
    let cpu_pct = get(2).parse::<f64>().unwrap_or(0.0);
    let mut mem_p = get(3).split('\t');
    let mem_used_mb = mem_p.next().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
    let mem_total_mb = mem_p.next().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
    let mut d_p = get(4).split('\t');
    let disk_used_gb = d_p.next().and_then(|s| s.trim().parse().ok()).unwrap_or(0.0);
    let disk_total_gb = d_p.next().and_then(|s| s.trim().parse().ok()).unwrap_or(0.0);
    let mut n_p = get(5).split('\t');
    let net_rx_bytes = n_p.next().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
    let net_tx_bytes = n_p.next().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
    Ok(SshServerMetrics {
        uptime,
        node_version,
        cpu_pct,
        mem_used_mb,
        mem_total_mb,
        disk_used_gb,
        disk_total_gb,
        net_rx_bytes,
        net_tx_bytes,
    })
}

pub fn record_member_login(profile: &SshProfile) -> Result<(), String> {
    let entry = SshMemberLogin {
        ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        actor: actor_name(profile),
        ssh_user: profile.user.trim().to_string(),
        os: std::env::consts::OS.to_string(),
    };
    let line = format!(
        "{}\n",
        serde_json::to_string(&entry).map_err(|e| e.to_string())?
    );
    run_ssh_stdin(profile, "cat >> \"$HOME/.meigit-members.jsonl\"", line.as_bytes())
}

pub fn ssh_list_member_logins(profile: &SshProfile) -> Result<Vec<SshMemberLogin>, String> {
    let res = run_ssh(
        profile,
        "if [ ! -f \"$HOME/.meigit-members.jsonl\" ]; then exit 0; fi; tail -n 10000 \"$HOME/.meigit-members.jsonl\"",
    )?;
    if res.exit_code != 0 {
        return Err(res.stderr.trim().to_string());
    }
    let mut parsed = Vec::new();
    for line in res.stdout.lines() {
        if let Ok(e) = serde_json::from_str::<SshMemberLogin>(line.trim()) {
            parsed.push(e);
        }
    }
    parsed.reverse();

    // Collapse consecutive duplicate (actor, ssh_user) entries from older polling logs,
    // and guarantee every unique member seen in the window is included.
    let mut out: Vec<SshMemberLogin> = Vec::new();
    let mut seen_members: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
    let mut last_key: Option<(String, String)> = None;
    for e in parsed {
        let key = (e.actor.trim().to_string(), e.ssh_user.trim().to_string());
        let is_new_member = seen_members.insert(key.clone());
        let is_transition = last_key.as_ref() != Some(&key);
        if (is_transition && out.len() < 80) || is_new_member {
            last_key = Some(key);
            out.push(e);
        }
    }
    Ok(out)
}

pub fn ssh_history_all(
    profile: &SshProfile,
    project_paths: &[String],
) -> Result<Vec<SshActivityEntry>, String> {
    let mut parts = Vec::new();
    parts.push(
        "if [ -f ~/.meigit-mcp.jsonl ]; then \
           tail -n 100 ~/.meigit-mcp.jsonl | awk '{ print \"VPS\\t\" $0 }'; \
         fi"
        .to_string(),
    );
    for p in project_paths {
        let qp = shell_quote(p.trim());
        let name = Path::new(p.trim())
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| p.trim().to_string());
        let qn = shell_quote(&name);
        parts.push(format!(
            "if [ -f {qp}/.meigit-backups/activity.jsonl ]; then \
               tail -n 80 {qp}/.meigit-backups/activity.jsonl | awk -v p={qn} '{{ print p \"\\t\" $0 }}'; \
             fi"
        ));
    }
    let script = parts.join("; ");
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 && res.stdout.trim().is_empty() {
        return Err(res.stderr.trim().to_string());
    }
    let mut out = Vec::new();
    for line in res.stdout.lines() {
        if let Some((proj, json_part)) = line.split_once('\t') {
            if let Ok(mut e) = serde_json::from_str::<SshActivityEntry>(json_part.trim()) {
                if e.project.is_empty() {
                    e.project = proj.to_string();
                }
                out.push(e);
            }
        }
    }
    out.sort_by(|a, b| b.ts.cmp(&a.ts));
    out.truncate(250);
    Ok(out)
}

fn validate_oid(oid: &str) -> Result<String, String> {
    let t = oid.trim();
    if t.is_empty() || t.len() > 64 || !t.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Commit hash không hợp lệ.".into());
    }
    Ok(t.to_string())
}

fn git_author_env(profile: &SshProfile) -> String {
    let name = actor_name(profile);
    let slug: String = name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let email = format!("{}@meigit.local", slug.trim_matches('-').if_empty("user"));
    format!(
        "GIT_AUTHOR_NAME={} GIT_AUTHOR_EMAIL={} GIT_COMMITTER_NAME={} GIT_COMMITTER_EMAIL={}",
        shell_quote(&name),
        shell_quote(&email),
        shell_quote(&name),
        shell_quote(&email),
    )
}

trait StrIfEmpty {
    fn if_empty<'a>(&'a self, fallback: &'a str) -> &'a str;
}

impl StrIfEmpty for str {
    fn if_empty<'a>(&'a self, fallback: &'a str) -> &'a str {
        if self.is_empty() {
            fallback
        } else {
            self
        }
    }
}

pub fn ssh_git_init(profile: &SshProfile, project_path: &str) -> Result<(), String> {
    let qp = shell_quote(project_path.trim());
    let env = git_author_env(profile);
    let script = format!(
        "cd {qp} && \
         if [ ! -d .git ]; then git init; fi && \
         touch .gitignore && \
         for p in '.meigit-backups/' '.meigit/' 'node_modules/' 'target/'; do \
           grep -qxF \"$p\" .gitignore 2>/dev/null || echo \"$p\" >> .gitignore; \
         done && \
         git add -A && \
         ({env} git commit -m 'Initial snapshot' >/dev/null 2>&1 || true)"
    );
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 {
        return Err(if res.stderr.trim().is_empty() {
            "Không khởi tạo được Git trên project này.".into()
        } else {
            res.stderr.trim().to_string()
        });
    }
    let _ = append_activity(profile, project_path, "add", "git init");
    Ok(())
}

pub fn ssh_git_commit_file(
    profile: &SshProfile,
    project_path: &str,
    rel_path: &str,
    message: &str,
) -> Result<String, String> {
    let norm = validate_rel_path(rel_path)?;
    let qp = shell_quote(project_path.trim());
    let qf = shell_quote(&norm);
    let qm = shell_quote(message.trim());
    let env = git_author_env(profile);
    let script = format!(
        "cd {qp} && [ -d .git ] || exit 0; \
         git add -- {qf} && \
         if ! git diff --cached --quiet -- {qf}; then \
           {env} git commit -m {qm} -- {qf} >/dev/null && git rev-parse --short HEAD; \
         fi"
    );
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 {
        return Ok(String::new());
    }
    Ok(res.stdout.trim().to_string())
}

pub fn ssh_git_commit_all(
    profile: &SshProfile,
    project_path: &str,
    message: &str,
) -> Result<String, String> {
    let msg = message.trim();
    if msg.is_empty() {
        return Err("Vui lòng nhập commit message.".into());
    }
    let qp = shell_quote(project_path.trim());
    let qm = shell_quote(msg);
    let env = git_author_env(profile);
    let script = format!(
        "cd {qp} && [ -d .git ] || {{ echo 'NOT_GIT' >&2; exit 2; }} && \
         git add -A && \
         if git diff --cached --quiet; then echo 'NOTHING_TO_COMMIT'; exit 0; fi && \
         {env} git commit -m {qm} >/dev/null && git rev-parse --short HEAD"
    );
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 {
        return Err(if res.stderr.contains("NOT_GIT") {
            "Thư mục này chưa bật Git tracking.".into()
        } else {
            res.stderr.trim().to_string()
        });
    }
    let out = res.stdout.trim().to_string();
    if out == "NOTHING_TO_COMMIT" {
        return Err("Không có thay đổi nào để commit.".into());
    }
    let _ = append_activity_full(
        profile,
        project_path,
        "commit",
        &format!("{out}: {msg}"),
        msg,
        &out,
        "app",
    );
    let _ = send_webhook_if_enabled(profile, project_path, &format!("Commit `{out}`: {msg}"));
    Ok(out)
}

fn parse_rich_commits(raw: &str) -> Vec<SshRichCommit> {
    let mut out = Vec::new();
    let mut current: Option<SshRichCommit> = None;

    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("___COMMIT___\t") {
            if let Some(c) = current.take() {
                out.push(c);
            }
            let mut parts = rest.splitn(5, '\t');
            if let (Some(oid), Some(short_oid), Some(author), Some(date), Some(subject)) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) {
                current = Some(SshRichCommit {
                    oid: oid.to_string(),
                    short_oid: short_oid.to_string(),
                    author: author.to_string(),
                    date: date.to_string(),
                    subject: subject.to_string(),
                    files_changed: 0,
                    insertions: 0,
                    deletions: 0,
                });
            }
        } else if let Some(ref mut c) = current {
            let trimmed = line.trim();
            if trimmed.contains("file changed") || trimmed.contains("files changed") {
                for seg in trimmed.split(',') {
                    let s = seg.trim();
                    let num = s.split_whitespace().next().and_then(|n| n.parse::<usize>().ok()).unwrap_or(0);
                    if s.contains("file") {
                        c.files_changed = num;
                    } else if s.contains("insertion") {
                        c.insertions = num;
                    } else if s.contains("deletion") {
                        c.deletions = num;
                    }
                }
            }
        }
    }
    if let Some(c) = current {
        out.push(c);
    }
    out
}

pub fn ssh_git_history_rich(
    profile: &SshProfile,
    project_path: &str,
    limit: usize,
) -> Result<Vec<SshRichCommit>, String> {
    let qp = shell_quote(project_path.trim());
    let n = limit.clamp(1, 200);
    let script = format!(
        "cd {qp} && [ -d .git ] || exit 0 && \
         git log -n {n} --shortstat --date=format:'%Y-%m-%d %H:%M:%S' \
         --format='___COMMIT___%x09%H%x09%h%x09%an%x09%ad%x09%s' 2>/dev/null || true"
    );
    let res = run_ssh(profile, &script)?;
    Ok(parse_rich_commits(&res.stdout))
}

pub fn ssh_git_file_history(
    profile: &SshProfile,
    project_path: &str,
    rel_path: &str,
) -> Result<Vec<SshRichCommit>, String> {
    let norm = validate_rel_path(rel_path)?;
    let qp = shell_quote(project_path.trim());
    let qf = shell_quote(&norm);
    let script = format!(
        "cd {qp} && [ -d .git ] || exit 0 && \
         git log -n 50 --follow --shortstat --date=format:'%Y-%m-%d %H:%M:%S' \
         --format='___COMMIT___%x09%H%x09%h%x09%an%x09%ad%x09%s' -- {qf} 2>/dev/null || true"
    );
    let res = run_ssh(profile, &script)?;
    Ok(parse_rich_commits(&res.stdout))
}

pub fn ssh_git_commit_detail(
    profile: &SshProfile,
    project_path: &str,
    oid: &str,
) -> Result<SshCommitDetail, String> {
    let v_oid = validate_oid(oid)?;
    let qp = shell_quote(project_path.trim());
    let qoid = shell_quote(&v_oid);
    let script = format!(
        "cd {qp} && \
         git show --no-patch --date=format:'%Y-%m-%d %H:%M:%S' \
           --format='%H%x09%h%x09%an%x09%ad%x09%s' {qoid} && \
         echo '___BODY___' && \
         git show --no-patch --format='%b' {qoid} && \
         echo '___FILES___' && \
         git diff-tree --no-commit-id --name-status -r {qoid} && \
         echo '___DIFF___' && \
         git show --patch --no-color --format='' {qoid} | head -c 250000"
    );
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 && res.stdout.trim().is_empty() {
        return Err(res.stderr.trim().to_string());
    }
    let (head_part, rest1) = res.stdout.split_once("\n___BODY___\n").unwrap_or((&res.stdout, ""));
    let (body_part, rest2) = rest1.split_once("\n___FILES___\n").unwrap_or((rest1, ""));
    let (files_part, diff_part) = rest2.split_once("\n___DIFF___\n").unwrap_or((rest2, ""));

    let mut hp = head_part.trim().splitn(5, '\t');
    let full_oid = hp.next().unwrap_or(&v_oid).to_string();
    let short_oid = hp.next().unwrap_or(&v_oid).to_string();
    let author = hp.next().unwrap_or("").to_string();
    let date = hp.next().unwrap_or("").to_string();
    let subject = hp.next().unwrap_or("").to_string();

    let mut files = Vec::new();
    for line in files_part.lines() {
        let mut p = line.splitn(2, '\t');
        if let (Some(st), Some(path)) = (p.next(), p.next()) {
            if !path.trim().is_empty() {
                files.push(SshCommitFile {
                    status: st.trim().to_string(),
                    path: path.trim().to_string(),
                });
            }
        }
    }

    Ok(SshCommitDetail {
        oid: full_oid,
        short_oid,
        author,
        date,
        subject,
        body: body_part.trim().to_string(),
        files,
        diff: diff_part.to_string(),
    })
}

pub fn ssh_git_revert_commit(
    profile: &SshProfile,
    project_path: &str,
    oid: &str,
) -> Result<(), String> {
    let v_oid = validate_oid(oid)?;
    let qp = shell_quote(project_path.trim());
    let qoid = shell_quote(&v_oid);
    let env = git_author_env(profile);
    let script = format!(
        "cd {qp} && ({env} git revert --no-edit {qoid} || (git revert --abort 2>/dev/null; exit 9))"
    );
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 {
        return Err(if res.exit_code == 9 {
            "Revert bị xung đột nên đã tự hủy an toàn.".into()
        } else {
            res.stderr.trim().to_string()
        });
    }
    let _ = append_activity_full(profile, project_path, "revert", &v_oid, "", &v_oid, "app");
    Ok(())
}

pub fn ssh_git_restore_file_at(
    profile: &SshProfile,
    project_path: &str,
    oid: &str,
    rel_path: &str,
) -> Result<(), String> {
    let v_oid = validate_oid(oid)?;
    let norm = validate_rel_path(rel_path)?;
    let qp = shell_quote(project_path.trim());
    let qoid = shell_quote(&v_oid);
    let qf = shell_quote(&norm);
    let env = git_author_env(profile);
    let msg = shell_quote(&format!("restore: {norm} from {}", &v_oid[..v_oid.len().min(7)]));
    let script = format!(
        "cd {qp} && git checkout {qoid} -- {qf} && git add -- {qf} && \
         if ! git diff --cached --quiet -- {qf}; then {env} git commit -m {msg} -- {qf} >/dev/null; fi"
    );
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 {
        return Err(res.stderr.trim().to_string());
    }
    let _ = append_activity_full(
        profile,
        project_path,
        "restore-file",
        &format!("{norm} @{}", &v_oid[..v_oid.len().min(7)]),
        "",
        &v_oid,
        "app",
    );
    Ok(())
}

fn validate_git_ref(name: &str) -> Result<String, String> {
    let t = name.trim();
    if t.is_empty()
        || t.len() > 80
        || t.starts_with('-')
        || t.contains("..")
        || t.contains(' ')
        || !t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'))
    {
        return Err("Tên nhánh/tag không hợp lệ.".into());
    }
    Ok(t.to_string())
}

// ===== Phase 2: Branches, Merge, Tags/Releases, Stash, Blame =====

pub fn ssh_git_branches(
    profile: &SshProfile,
    project_path: &str,
) -> Result<SshBranchesInfo, String> {
    let qp = shell_quote(project_path.trim());
    let script = format!(
        "cd {qp} && [ -d .git ] || exit 0 && \
         CUR=$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo ''); \
         echo \"___CUR___$CUR\"; \
         git for-each-ref --format='%(refname:short)' refs/heads/ 2>/dev/null | sort"
    );
    let res = run_ssh(profile, &script)?;
    let mut current = String::new();
    let mut branches = Vec::new();
    for line in res.stdout.lines() {
        if let Some(c) = line.strip_prefix("___CUR___") {
            current = c.trim().to_string();
        } else if !line.trim().is_empty() {
            branches.push(line.trim().to_string());
        }
    }
    Ok(SshBranchesInfo { current, branches })
}

pub fn ssh_git_create_branch(
    profile: &SshProfile,
    project_path: &str,
    name: &str,
) -> Result<(), String> {
    let b = validate_git_ref(name)?;
    let qp = shell_quote(project_path.trim());
    let qb = shell_quote(&b);
    let res = run_ssh(profile, &format!("cd {qp} && git checkout -b {qb}"))?;
    if res.exit_code != 0 {
        return Err(res.stderr.trim().to_string());
    }
    let _ = append_activity(profile, project_path, "branch-new", &b);
    Ok(())
}

pub fn ssh_git_checkout_branch(
    profile: &SshProfile,
    project_path: &str,
    name: &str,
) -> Result<(), String> {
    let b = validate_git_ref(name)?;
    let qp = shell_quote(project_path.trim());
    let qb = shell_quote(&b);
    let res = run_ssh(profile, &format!("cd {qp} && git checkout {qb}"))?;
    if res.exit_code != 0 {
        return Err(res.stderr.trim().to_string());
    }
    let _ = append_activity(profile, project_path, "checkout", &b);
    Ok(())
}

pub fn ssh_git_delete_branch(
    profile: &SshProfile,
    project_path: &str,
    name: &str,
) -> Result<(), String> {
    let b = validate_git_ref(name)?;
    let qp = shell_quote(project_path.trim());
    let qb = shell_quote(&b);
    let res = run_ssh(profile, &format!("cd {qp} && git branch -D {qb}"))?;
    if res.exit_code != 0 {
        return Err(res.stderr.trim().to_string());
    }
    let _ = append_activity(profile, project_path, "branch-del", &b);
    Ok(())
}

pub fn ssh_git_merge_branch(
    profile: &SshProfile,
    project_path: &str,
    source_branch: &str,
) -> Result<String, String> {
    let b = validate_git_ref(source_branch)?;
    let qp = shell_quote(project_path.trim());
    let qb = shell_quote(&b);
    let env = git_author_env(profile);
    let script = format!(
        "cd {qp} && ({env} git merge --no-ff --no-edit {qb} || \
         (CONFL=$(git diff --name-only --diff-filter=U | tr '\\n' ', '); \
          git merge --abort 2>/dev/null; \
          echo \"CONFLICT:$CONFL\" >&2; exit 9))"
    );
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 {
        if res.exit_code == 9 {
            return Err(format!("Merge xung đột (đã tự hủy an toàn): {}", res.stderr.trim()));
        }
        return Err(res.stderr.trim().to_string());
    }
    let _ = append_activity(profile, project_path, "merge", &b);
    let _ = send_webhook_if_enabled(profile, project_path, &format!("Merged branch `{b}`"));
    Ok(res.stdout.trim().to_string())
}

pub fn ssh_git_tags_list(
    profile: &SshProfile,
    project_path: &str,
) -> Result<Vec<SshTagEntry>, String> {
    let qp = shell_quote(project_path.trim());
    let script = format!(
        "cd {qp} && [ -d .git ] || exit 0 && \
         git tag -l --sort=-creatordate --format='%(refname:short)%x09%(creatordate:short)%x09%(contents:subject)' 2>/dev/null | head -n 50"
    );
    let res = run_ssh(profile, &script)?;
    let mut out = Vec::new();
    for line in res.stdout.lines() {
        let mut parts = line.splitn(3, '\t');
        if let Some(name) = parts.next() {
            if !name.trim().is_empty() {
                out.push(SshTagEntry {
                    name: name.trim().to_string(),
                    date: parts.next().unwrap_or("").trim().to_string(),
                    message: parts.next().unwrap_or("").trim().to_string(),
                });
            }
        }
    }
    Ok(out)
}

pub fn ssh_git_create_release(
    profile: &SshProfile,
    project_path: &str,
    tag_name: &str,
    message: &str,
) -> Result<String, String> {
    let t = validate_git_ref(tag_name)?;
    let msg = if message.trim().is_empty() {
        format!("Release {t}")
    } else {
        message.trim().to_string()
    };
    let qp = shell_quote(project_path.trim());
    let qt = shell_quote(&t);
    let qm = shell_quote(&msg);
    let env = git_author_env(profile);
    let script = format!("cd {qp} && [ -d .git ] || {{ echo 'NOT_GIT' >&2; exit 2; }} && {env} git tag -a {qt} -m {qm}");
    let res = run_ssh(profile, &script)?;
    if res.exit_code != 0 {
        return Err(res.stderr.trim().to_string());
    }
    let archive = ssh_backup_create(profile, project_path, Some(&format!("release-{t}")))?;
    let _ = append_activity(profile, project_path, "release", &format!("{t} ({archive})"));
    let _ = send_webhook_if_enabled(profile, project_path, &format!("Release **{t}**: {msg}"));
    Ok(archive)
}

pub fn ssh_git_stash_list(
    profile: &SshProfile,
    project_path: &str,
) -> Result<Vec<SshStashEntry>, String> {
    let qp = shell_quote(project_path.trim());
    let res = run_ssh(
        profile,
        &format!("cd {qp} && [ -d .git ] || exit 0 && git stash list --format='%gd%x09%s' 2>/dev/null | head -n 30"),
    )?;
    let mut out = Vec::new();
    for line in res.stdout.lines() {
        if let Some((idx, msg)) = line.split_once('\t') {
            out.push(SshStashEntry {
                index: idx.trim().to_string(),
                message: msg.trim().to_string(),
            });
        }
    }
    Ok(out)
}

pub fn ssh_git_stash_save(
    profile: &SshProfile,
    project_path: &str,
    message: &str,
) -> Result<(), String> {
    let qp = shell_quote(project_path.trim());
    let msg = if message.trim().is_empty() {
        format!("WIP by {}", actor_name(profile))
    } else {
        message.trim().to_string()
    };
    let res = run_ssh(
        profile,
        &format!("cd {qp} && git stash push -u -m {}", shell_quote(&msg)),
    )?;
    if res.exit_code != 0 {
        return Err(res.stderr.trim().to_string());
    }
    let _ = append_activity(profile, project_path, "stash", &msg);
    Ok(())
}

pub fn ssh_git_stash_pop(
    profile: &SshProfile,
    project_path: &str,
    stash_ref: &str,
) -> Result<(), String> {
    let r = stash_ref.trim();
    if !r.starts_with("stash@{") || !r.ends_with('}') {
        return Err("Stash ref không hợp lệ.".into());
    }
    let qp = shell_quote(project_path.trim());
    let res = run_ssh(
        profile,
        &format!("cd {qp} && git stash pop {}", shell_quote(r)),
    )?;
    if res.exit_code != 0 {
        return Err(res.stderr.trim().to_string());
    }
    let _ = append_activity(profile, project_path, "stash-pop", r);
    Ok(())
}

pub fn ssh_git_blame(
    profile: &SshProfile,
    project_path: &str,
    rel_path: &str,
) -> Result<Vec<SshBlameLine>, String> {
    let norm = validate_rel_path(rel_path)?;
    let qp = shell_quote(project_path.trim());
    let qf = shell_quote(&norm);
    let script = format!(
        "cd {qp} && [ -d .git ] || exit 0 && git blame --line-porcelain -- {qf} 2>/dev/null | awk '
          /^[0-9a-f]{{40}} / {{ hash=substr($1,1,7); line=$3 }}
          /^author / {{ sub(/^author /, \"\"); author=$0 }}
          /^author-time / {{ ts=$2 }}
          /^\\t/ {{ printf \"%s\\t%s\\t%s\\t%s\\n\", line, hash, author, ts }}' | head -n 1000"
    );
    let res = run_ssh(profile, &script)?;
    let mut out = Vec::new();
    for line in res.stdout.lines() {
        let mut parts = line.splitn(4, '\t');
        if let (Some(lno), Some(hash), Some(author), Some(ts_s)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        {
            let date = ts_s
                .trim()
                .parse::<i64>()
                .ok()
                .and_then(|sec| chrono::DateTime::from_timestamp(sec, 0))
                .map(|dt| dt.format("%Y-%m-%d").to_string())
                .unwrap_or_default();
            out.push(SshBlameLine {
                line: lno.trim().parse().unwrap_or(0),
                short_oid: hash.trim().to_string(),
                author: author.trim().to_string(),
                date,
            });
        }
    }
    Ok(out)
}

// ===== Phase 3: Issues/Tasks, Commit Review Comments, Rules/Soft-Locks =====

pub fn ssh_issues_list(
    profile: &SshProfile,
    project_path: &str,
) -> Result<Vec<SshIssueEntry>, String> {
    let qp = shell_quote(project_path.trim());
    let res = run_ssh(
        profile,
        &format!("if [ -f {qp}/.meigit/issues.json ]; then cat {qp}/.meigit/issues.json; fi"),
    )?;
    if res.stdout.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str::<Vec<SshIssueEntry>>(&res.stdout).map_err(|e| e.to_string())
}

fn save_issues(
    profile: &SshProfile,
    project_path: &str,
    items: &[SshIssueEntry],
) -> Result<(), String> {
    let json = serde_json::to_string_pretty(items).map_err(|e| e.to_string())?;
    let qp = shell_quote(project_path.trim());
    run_ssh_stdin(
        profile,
        &format!("mkdir -p {qp}/.meigit && cat > {qp}/.meigit/issues.json"),
        json.as_bytes(),
    )
}

pub fn ssh_issue_create(
    profile: &SshProfile,
    project_path: &str,
    title: &str,
    body: &str,
    label: &str,
    assignee: &str,
) -> Result<SshIssueEntry, String> {
    let t = title.trim();
    if t.is_empty() {
        return Err("Tiêu đề task không được để trống.".into());
    }
    let mut items = ssh_issues_list(profile, project_path)?;
    let next_id = items.iter().map(|i| i.id).max().unwrap_or(0) + 1;
    let entry = SshIssueEntry {
        id: next_id,
        title: t.to_string(),
        body: body.trim().to_string(),
        label: if label.trim().is_empty() { "task".into() } else { label.trim().to_string() },
        status: "open".into(),
        assignee: assignee.trim().to_string(),
        author: actor_name(profile),
        ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        comments: Vec::new(),
    };
    items.insert(0, entry.clone());
    save_issues(profile, project_path, &items)?;
    let _ = append_activity(profile, project_path, "issue-new", &format!("#{next_id} {t}"));
    Ok(entry)
}

pub fn ssh_issue_update_status(
    profile: &SshProfile,
    project_path: &str,
    id: u64,
    status: &str,
) -> Result<(), String> {
    let mut items = ssh_issues_list(profile, project_path)?;
    let Some(item) = items.iter_mut().find(|i| i.id == id) else {
        return Err("Không tìm thấy issue.".into());
    };
    item.status = status.trim().to_string();
    save_issues(profile, project_path, &items)?;
    let _ = append_activity(profile, project_path, "issue-status", &format!("#{id} -> {status}"));
    Ok(())
}

pub fn ssh_issue_comment(
    profile: &SshProfile,
    project_path: &str,
    id: u64,
    body: &str,
) -> Result<(), String> {
    let text = body.trim();
    if text.is_empty() {
        return Err("Nội dung bình luận trống.".into());
    }
    let mut items = ssh_issues_list(profile, project_path)?;
    let Some(item) = items.iter_mut().find(|i| i.id == id) else {
        return Err("Không tìm thấy issue.".into());
    };
    item.comments.push(SshIssueComment {
        author: actor_name(profile),
        ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        body: text.to_string(),
    });
    save_issues(profile, project_path, &items)
}

pub fn ssh_commit_comments_list(
    profile: &SshProfile,
    project_path: &str,
    oid: &str,
) -> Result<Vec<SshCommitComment>, String> {
    let v_oid = validate_oid(oid)?;
    let qp = shell_quote(project_path.trim());
    let res = run_ssh(
        profile,
        &format!("if [ -f {qp}/.meigit/reviews.jsonl ]; then cat {qp}/.meigit/reviews.jsonl; fi"),
    )?;
    let mut out = Vec::new();
    for line in res.stdout.lines() {
        if let Ok(c) = serde_json::from_str::<SshCommitComment>(line.trim()) {
            if c.oid == v_oid || c.oid.starts_with(&v_oid) || v_oid.starts_with(&c.oid) {
                out.push(c);
            }
        }
    }
    Ok(out)
}

pub fn ssh_commit_comment_add(
    profile: &SshProfile,
    project_path: &str,
    oid: &str,
    body: &str,
) -> Result<(), String> {
    let v_oid = validate_oid(oid)?;
    let text = body.trim();
    if text.is_empty() {
        return Err("Bình luận trống.".into());
    }
    let entry = SshCommitComment {
        oid: v_oid,
        author: actor_name(profile),
        ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        body: text.to_string(),
    };
    let line = format!("{}\n", serde_json::to_string(&entry).map_err(|e| e.to_string())?);
    let qp = shell_quote(project_path.trim());
    run_ssh_stdin(
        profile,
        &format!("mkdir -p {qp}/.meigit && cat >> {qp}/.meigit/reviews.jsonl"),
        line.as_bytes(),
    )
}

pub fn ssh_rules_get(
    profile: &SshProfile,
    project_path: &str,
) -> Result<SshProjectRules, String> {
    let qp = shell_quote(project_path.trim());
    let res = run_ssh(
        profile,
        &format!("if [ -f {qp}/.meigit/rules.json ]; then cat {qp}/.meigit/rules.json; fi"),
    )?;
    if res.stdout.trim().is_empty() {
        return Ok(SshProjectRules::default());
    }
    Ok(serde_json::from_str::<SshProjectRules>(&res.stdout).unwrap_or_default())
}

pub fn ssh_rules_save(
    profile: &SshProfile,
    project_path: &str,
    rules: &SshProjectRules,
) -> Result<(), String> {
    let json = serde_json::to_string_pretty(rules).map_err(|e| e.to_string())?;
    let qp = shell_quote(project_path.trim());
    run_ssh_stdin(
        profile,
        &format!("mkdir -p {qp}/.meigit && cat > {qp}/.meigit/rules.json"),
        json.as_bytes(),
    )?;
    let _ = append_activity(profile, project_path, "rules", "update rules/locks");
    Ok(())
}

fn send_webhook_if_enabled(profile: &SshProfile, project_path: &str, message: &str) -> Result<(), String> {
    let rules = ssh_rules_get(profile, project_path)?;
    if !rules.webhook_enabled || !rules.webhook_url.starts_with("https://") {
        return Ok(());
    }
    let payload = serde_json::json!({
        "content": format!("[MeiGit · {}] {}", actor_name(profile), message),
    });
    let qp = shell_quote(&rules.webhook_url);
    let qd = shell_quote(&payload.to_string());
    let _ = run_ssh(
        profile,
        &format!("curl -fsS -m 5 -H 'Content-Type: application/json' -d {qd} {qp} >/dev/null 2>&1 || true"),
    );
    Ok(())
}

pub fn ssh_webhook_test(
    profile: &SshProfile,
    project_path: &str,
    webhook_url: &str,
) -> Result<(), String> {
    let url = webhook_url.trim();
    if !url.starts_with("https://") {
        return Err("Webhook URL phải bắt đầu bằng https://".into());
    }
    let payload = serde_json::json!({
        "content": format!("[MeiGit] Test webhook từ {} ({})", actor_name(profile), project_path),
    });
    let res = run_ssh(
        profile,
        &format!(
            "curl -fsS -m 8 -H 'Content-Type: application/json' -d {} {}",
            shell_quote(&payload.to_string()),
            shell_quote(url)
        ),
    )?;
    if res.exit_code != 0 {
        return Err(if res.stderr.trim().is_empty() {
            "Gửi webhook thất bại.".into()
        } else {
            res.stderr.trim().to_string()
        });
    }
    Ok(())
}

// ===== Phase 4: Env Manager =====

pub fn ssh_env_read(
    profile: &SshProfile,
    project_path: &str,
) -> Result<Vec<SshEnvPair>, String> {
    let qp = shell_quote(project_path.trim());
    let res = run_ssh(
        profile,
        &format!("if [ -f {qp}/.env ]; then cat {qp}/.env; fi"),
    )?;
    let mut pairs = Vec::new();
    for line in res.stdout.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            pairs.push(SshEnvPair {
                key: k.trim().to_string(),
                value: v.to_string(),
            });
        }
    }
    Ok(pairs)
}

pub fn ssh_env_save(
    profile: &SshProfile,
    project_path: &str,
    pairs: &[SshEnvPair],
) -> Result<(), String> {
    let mut content = String::new();
    for p in pairs {
        let k = p.key.trim();
        if !k.is_empty() {
            content.push_str(&format!("{k}={}\n", p.value));
        }
    }
    let full = format!("{}/.env", project_path.trim_end_matches('/'));
    run_ssh_stdin(profile, &format!("cat > {}", shell_quote(&full)), content.as_bytes())?;
    let _ = append_activity(profile, project_path, "env", &format!("updated {} keys", pairs.len()));
    Ok(())
}

// ===== Sync & Run Client Locally + Download / Upload =====

pub fn ssh_download_file(
    profile: &SshProfile,
    project_path: &str,
    rel_path: &str,
) -> Result<String, String> {
    let norm = validate_rel_path(rel_path)?;
    let full = format!("{}/{}", project_path.trim_end_matches('/'), norm);
    let filename = Path::new(&norm)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "download".to_string());
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let dl_dir = home.join("Downloads");
    let _ = std::fs::create_dir_all(&dl_dir);
    let dest = dl_dir.join(&filename);

    validate_profile(profile)?;
    let output = build_ssh_cmd(profile, &format!("cat {}", shell_quote(&full)))?
        .output()
        .map_err(|e| format!("Không chạy được ssh: {e}"))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if err.is_empty() { "Tải tệp thất bại.".into() } else { err });
    }
    meigit_platform::atomic_write_bytes(&dest, &output.stdout).map_err(|e| e.to_string())?;
    Ok(dest.to_string_lossy().to_string())
}

pub fn ssh_upload_file_bytes(
    profile: &SshProfile,
    project_path: &str,
    target_dir: &str,
    file_name: &str,
    bytes: &[u8],
) -> Result<String, String> {
    let clean_name = file_name.trim().replace('\\', "/");
    if clean_name.is_empty() || clean_name.contains('/') || clean_name.contains("..") {
        return Err("Tên tệp tải lên không hợp lệ.".into());
    }
    let rel = if target_dir.trim().is_empty() {
        clean_name
    } else {
        format!("{}/{}", target_dir.trim().trim_matches('/'), clean_name)
    };
    let norm = validate_rel_path(&rel)?;
    let full = format!("{}/{}", project_path.trim_end_matches('/'), norm);
    let parent = Path::new(&full)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| project_path.to_string());
    let script = format!("mkdir -p {} && cat > {}", shell_quote(&parent), shell_quote(&full));
    run_ssh_stdin(profile, &script, bytes)?;
    let _ = append_activity(profile, project_path, "add", &norm);
    Ok(norm)
}

pub fn ssh_sync_and_run_local(
    profile: &SshProfile,
    project_path: &str,
    run_cmd: &str,
    target_dir: Option<&str>,
) -> Result<SshSyncRunResult, String> {
    validate_profile(profile)?;
    let proj_name = Path::new(project_path.trim())
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "vps-project".to_string());
    let safe_name: String = proj_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '_' })
        .collect();

    let mirror_dir = if let Some(custom) = target_dir.map(str::trim).filter(|s| !s.is_empty()) {
        std::path::PathBuf::from(custom)
    } else {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        home.join("MeiGitProjects").join("_vps_mirrors").join(&safe_name)
    };
    std::fs::create_dir_all(&mirror_dir).map_err(|e| format!("Không tạo được thư mục lưu: {e}"))?;

    // Stream tar.gz directly from VPS -> local mirror, preserving local .gradle / build / run / .git cache.
    let qp = shell_quote(project_path.trim());
    let remote_tar = format!(
        "cd {qp} && tar -czf - \
         --exclude='.git' \
         --exclude='.meigit*' \
         --exclude='node_modules' \
         --exclude='target' \
         --exclude='build' \
         --exclude='.gradle' \
         --exclude='run' \
         ."
    );
    let mut ssh_child = build_ssh_cmd(profile, &remote_tar)?
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Không chạy được ssh sync: {e}"))?;

    let ssh_stdout = ssh_child.stdout.take().ok_or("Không lấy được luồng dữ liệu từ SSH.")?;
    let mut tar_cmd = Command::new("tar");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        tar_cmd.creation_flags(0x0800_0000);
    }
    let tar_status = tar_cmd
        .arg("-xzf")
        .arg("-")
        .arg("-C")
        .arg(&mirror_dir)
        .stdin(ssh_stdout)
        .status()
        .map_err(|e| format!("Không giải nén được bằng tar: {e}"))?;

    let ssh_out = ssh_child.wait_with_output().map_err(|e| e.to_string())?;
    if !tar_status.success() || !ssh_out.status.success() {
        let err = String::from_utf8_lossy(&ssh_out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            "Đồng bộ mã nguồn từ VPS về máy thất bại.".into()
        } else {
            err
        });
    }

    // Ensure gradlew is executable on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let gw = mirror_dir.join("gradlew");
        if gw.exists() {
            if let Ok(meta) = std::fs::metadata(&gw) {
                let mut perms = meta.permissions();
                perms.set_mode(perms.mode() | 0o111);
                let _ = std::fs::set_permissions(&gw, perms);
            }
        }
    }

    let default_cmd = if cfg!(windows) { "gradlew.bat runClient" } else { "./gradlew runClient" };
    let final_cmd = if run_cmd.trim().is_empty() { default_cmd } else { run_cmd.trim() };

    let mirror_str = mirror_dir.to_string_lossy().to_string();
    let launched_with = {
        #[cfg(windows)]
        {
            Command::new("cmd")
                .args(["/c", "start", "", "cmd", "/k", &format!("cd /d \"{mirror_str}\" && {final_cmd}")])
                .spawn()
                .map_err(|e| format!("Không mở được terminal Windows: {e}"))?;
            "cmd".to_string()
        }
        #[cfg(not(windows))]
        {
            let sh_body = format!("cd {} && {final_cmd}; echo; read -p 'Press Enter to close...' _", shell_quote(&mirror_str));
            let candidates: &[(&str, &[&str])] = &[
                ("kitty", &["sh", "-c"]),
                ("alacritty", &["-e", "sh", "-c"]),
                ("konsole", &["-e", "sh", "-c"]),
                ("gnome-terminal", &["--", "sh", "-c"]),
                ("xterm", &["-e", "sh", "-c"]),
            ];
            let mut spawned: Option<String> = None;
            for (term, prefix) in candidates {
                let mut c = Command::new(term);
                for a in *prefix {
                    c.arg(a);
                }
                c.arg(&sh_body);
                if c.spawn().is_ok() {
                    spawned = Some((*term).to_string());
                    break;
                }
            }
            if let Some(t) = spawned {
                t
            } else {
                let log_file = mirror_dir.join(".meigit-runclient.log");
                Command::new("sh")
                    .arg("-c")
                    .arg(format!(
                        "cd {} && nohup sh -c {} > {} 2>&1 < /dev/null &",
                        shell_quote(&mirror_str),
                        shell_quote(final_cmd),
                        shell_quote(&log_file.to_string_lossy())
                    ))
                    .spawn()
                    .map_err(|e| format!("Không khởi chạy được lệnh local: {e}"))?;
                format!("background ({})", log_file.display())
            }
        }
    };

    Ok(SshSyncRunResult {
        mirror_dir: mirror_str,
        launched_with,
    })
}
