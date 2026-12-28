#[path = "../ssh_workspace.rs"]
mod ssh_workspace;

use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

fn ssh_profile_path() -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join("MeiGitProjects")
        .join("_app_data")
        .join("config")
        .join("ssh-profile.json")
}

fn load_profile() -> Result<ssh_workspace::SshProfile, String> {
    let path = ssh_profile_path();
    let mut profile = ssh_workspace::load_ssh_profile(&path).ok_or_else(|| {
        format!(
            "Chưa có cấu hình VPS SSH tại {}. Hãy mở MeiGit và kết nối VPS SSH trước.",
            path.display()
        )
    })?;
    if profile.password.as_deref().unwrap_or("").is_empty() {
        if let Some(config_dir) = path.parent() {
            let key_file = config_dir.join("session.key");
            let vault_file = config_dir.join("secrets.enc.json");
            if key_file.exists() && vault_file.exists() {
                if let Ok(key_str) = std::fs::read_to_string(&key_file) {
                    if let Ok(store) =
                        meigit_platform::EncryptedFileSecretStore::new(vault_file, key_str.trim())
                    {
                        use meigit_platform::SecretStore;
                        if let Ok(pw) = store.get("meigit", "ssh_password") {
                            if !pw.is_empty() {
                                profile.password = Some(pw);
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(profile)
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "vps_list_projects",
            "description": "Liệt kê các thư mục dự án trong thư mục gốc đã cấu hình trên VPS SSH.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "vps_list_files",
            "description": "Liệt kê các tệp trong một thư mục dự án trên VPS (bỏ qua .git, node_modules, target, build, dist).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Đường dẫn tuyệt đối tới thư mục dự án trên VPS"
                    }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_read_file",
            "description": "Đọc nội dung một tệp văn bản (tối đa 512 KB) bên trong thư mục dự án trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "rel_path": { "type": "string", "description": "Đường dẫn tương đối bên trong project" }
                },
                "required": ["project_path", "rel_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_write_file",
            "description": "Ghi đè hoặc tạo mới một tệp văn bản trực tiếp trong thư mục dự án trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "rel_path": { "type": "string", "description": "Đường dẫn tương đối bên trong project" },
                    "content": { "type": "string" }
                },
                "required": ["project_path", "rel_path", "content"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_run_command",
            "description": "Chạy một lệnh shell bên trong thư mục dự án trên VPS và trả về exit_code, stdout, stderr.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "command": { "type": "string" }
                },
                "required": ["project_path", "command"],
                "additionalProperties": false
            }
        }
    ])
}

#[derive(Debug, Clone, Default)]
struct McpClientIdentity {
    raw_name: String,
    version: String,
}

fn friendly_ai_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "MCP Client".to_string();
    }
    let low = trimmed.to_lowercase();
    if low.contains("antigravity") {
        "Antigravity".to_string()
    } else if low.contains("claude-code") || low.contains("claude code") {
        "Claude Code".to_string()
    } else if low.contains("claude") {
        "Claude".to_string()
    } else if low.contains("cursor") {
        "Cursor".to_string()
    } else if low.contains("windsurf") || low.contains("codeium") {
        "Windsurf".to_string()
    } else if low.contains("cline") {
        "Cline".to_string()
    } else if low.contains("roo") {
        "Roo Code".to_string()
    } else if low.contains("codex") {
        "Codex".to_string()
    } else if low.contains("gemini") {
        "Gemini".to_string()
    } else if low.contains("copilot") {
        "GitHub Copilot".to_string()
    } else if low.contains("vscode") || low.contains("visual studio code") {
        "VS Code".to_string()
    } else if low.contains("zed") {
        "Zed".to_string()
    } else {
        trimmed.to_string()
    }
}

fn local_hostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
        .unwrap_or_default()
}

fn resolve_actor_and_meta(
    profile: &ssh_workspace::SshProfile,
    client: &McpClientIdentity,
) -> (String, String) {
    let ai_label = std::env::var("MEIGIT_MCP_CLIENT")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| friendly_ai_name(&client.raw_name));

    let owner = std::env::var("MEIGIT_MCP_OWNER")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            profile
                .display_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
        })
        .or_else(|| {
            std::env::var("USER")
                .or_else(|_| std::env::var("USERNAME"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| profile.user.trim().to_string());

    let actor = if owner.is_empty() {
        ai_label.clone()
    } else {
        format!("{ai_label} · {owner}")
    };

    let host = local_hostname();
    let client_raw = if client.raw_name.trim().is_empty() {
        ai_label
    } else if client.version.trim().is_empty() {
        client.raw_name.trim().to_string()
    } else {
        format!("{} {}", client.raw_name.trim(), client.version.trim())
    };
    let meta = if host.is_empty() {
        format!("AI: {client_raw} | Của: {owner}")
    } else {
        format!("AI: {client_raw} | Của: {owner} | Máy: {host}")
    };
    (actor, meta)
}

fn call_tool(name: &str, args: &Value, client: &McpClientIdentity) -> Result<String, String> {
    let mut profile = load_profile()?;
    let (actor, meta) = resolve_actor_and_meta(&profile, client);
    profile.display_name = Some(actor);
    let with_meta = |body: String| format!("{meta}\n\n{body}");
    match name {
        "vps_list_projects" => match ssh_workspace::ssh_list_projects(&profile) {
            Ok(list) => {
                let names: Vec<String> = list.iter().map(|p| p.name.clone()).collect();
                let detail = with_meta(format!(
                    "Liệt kê {} thư mục dự án:\n{}",
                    list.len(),
                    names.join("\n")
                ));
                let _ = ssh_workspace::append_global_mcp_activity(
                    &profile,
                    "mcp-projects",
                    &format!("list_projects ({})", list.len()),
                    &detail,
                );
                serde_json::to_string_pretty(&list).map_err(|e| e.to_string())
            }
            Err(e) => {
                let _ = ssh_workspace::append_global_mcp_activity(
                    &profile,
                    "mcp-error",
                    "list_projects",
                    &with_meta(format!("Lỗi vps_list_projects:\n{e}")),
                );
                Err(e)
            }
        },
        "vps_list_files" => {
            let project_path = args
                .get("project_path")
                .and_then(Value::as_str)
                .ok_or("Thiếu tham số project_path")?;
            match ssh_workspace::ssh_list_files(&profile, project_path) {
                Ok(files) => {
                    let preview: Vec<&str> = files.iter().take(40).map(|s| s.as_str()).collect();
                    let extra = if files.len() > 40 {
                        format!("\n… (+{} tệp khác)", files.len() - 40)
                    } else {
                        String::new()
                    };
                    let detail = with_meta(format!(
                        "Liệt kê {} tệp trong {project_path}:\n{}{extra}",
                        files.len(),
                        preview.join("\n")
                    ));
                    let _ = ssh_workspace::append_activity_full(
                        &profile,
                        project_path,
                        "mcp-list",
                        &format!("list_files ({})", files.len()),
                        &detail,
                        "",
                        "mcp",
                    );
                    serde_json::to_string_pretty(&files).map_err(|e| e.to_string())
                }
                Err(e) => {
                    let _ = ssh_workspace::append_activity_full(
                        &profile,
                        project_path,
                        "mcp-error",
                        "list_files",
                        &with_meta(format!("Lỗi vps_list_files:\n{e}")),
                        "",
                        "mcp",
                    );
                    Err(e)
                }
            }
        }
        "vps_read_file" => {
            let project_path = args
                .get("project_path")
                .and_then(Value::as_str)
                .ok_or("Thiếu tham số project_path")?;
            let rel_path = args
                .get("rel_path")
                .and_then(Value::as_str)
                .ok_or("Thiếu tham số rel_path")?;
            match ssh_workspace::ssh_read_file(&profile, project_path, rel_path) {
                Ok(content) => {
                    let lines = content.lines().count();
                    let bytes = content.len();
                    let snippet = ssh_workspace::truncate_chars(&content, 800);
                    let detail = with_meta(format!(
                        "Đọc `{rel_path}` ({lines} dòng, {bytes} bytes)\n\n--- preview ---\n{snippet}"
                    ));
                    let _ = ssh_workspace::append_activity_full(
                        &profile,
                        project_path,
                        "mcp-read",
                        rel_path,
                        &detail,
                        "",
                        "mcp",
                    );
                    Ok(content)
                }
                Err(e) => {
                    let _ = ssh_workspace::append_activity_full(
                        &profile,
                        project_path,
                        "mcp-error",
                        rel_path,
                        &with_meta(format!("Lỗi vps_read_file `{rel_path}`:\n{e}")),
                        "",
                        "mcp",
                    );
                    Err(e)
                }
            }
        }
        "vps_write_file" => {
            let project_path = args
                .get("project_path")
                .and_then(Value::as_str)
                .ok_or("Thiếu tham số project_path")?;
            let rel_path = args
                .get("rel_path")
                .and_then(Value::as_str)
                .ok_or("Thiếu tham số rel_path")?;
            let content = args
                .get("content")
                .and_then(Value::as_str)
                .ok_or("Thiếu tham số content")?;
            match ssh_workspace::ssh_write_file_with_source(
                &profile,
                project_path,
                rel_path,
                content,
                "mcp",
            ) {
                Ok(oid) => {
                    if oid.is_empty() {
                        Ok(format!("Đã ghi thành công {rel_path} vào {project_path} trên VPS."))
                    } else {
                        Ok(format!("Đã ghi thành công {rel_path} vào {project_path} trên VPS (commit {oid})."))
                    }
                }
                Err(e) => {
                    let _ = ssh_workspace::append_activity_full(
                        &profile,
                        project_path,
                        "mcp-error",
                        rel_path,
                        &with_meta(format!("Lỗi vps_write_file `{rel_path}`:\n{e}")),
                        "",
                        "mcp",
                    );
                    Err(e)
                }
            }
        }
        "vps_run_command" => {
            let project_path = args
                .get("project_path")
                .and_then(Value::as_str)
                .ok_or("Thiếu tham số project_path")?;
            let command = args
                .get("command")
                .and_then(Value::as_str)
                .ok_or("Thiếu tham số command")?;
            let cmd_one_line: String = command
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(140)
                .collect();
            match ssh_workspace::ssh_run_command(&profile, project_path, command) {
                Ok(res) => {
                    let mut body = format!("$ {command}\nexit_code: {}\n", res.exit_code);
                    if !res.stdout.trim().is_empty() {
                        body.push_str("\n--- stdout ---\n");
                        body.push_str(&ssh_workspace::truncate_chars(res.stdout.trim_end(), 2400));
                        body.push('\n');
                    }
                    if !res.stderr.trim().is_empty() {
                        body.push_str("\n--- stderr ---\n");
                        body.push_str(&ssh_workspace::truncate_chars(res.stderr.trim_end(), 1400));
                        body.push('\n');
                    }
                    let _ = ssh_workspace::append_activity_full(
                        &profile,
                        project_path,
                        "mcp-cmd",
                        &cmd_one_line,
                        &with_meta(body),
                        "",
                        "mcp",
                    );
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())
                }
                Err(e) => {
                    let _ = ssh_workspace::append_activity_full(
                        &profile,
                        project_path,
                        "mcp-error",
                        &cmd_one_line,
                        &with_meta(format!("$ {command}\nLỗi SSH:\n{e}")),
                        "",
                        "mcp",
                    );
                    Err(e)
                }
            }
        }
        other => Err(format!("Tool không tồn tại: {other}")),
    }
}

fn send_json(out: &mut impl Write, val: &Value) {
    if let Ok(line) = serde_json::to_string(val) {
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }
}

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let mut client = McpClientIdentity::default();

    for line in stdin.lock().lines() {
        let Ok(raw) = line else { break };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let id = req.get("id").cloned();

        // Notifications have no id and expect no response.
        if id.is_none() {
            continue;
        }
        let id = id.unwrap();

        let response = match method {
            "initialize" => {
                if let Some(info) = req.get("params").and_then(|p| p.get("clientInfo")) {
                    if let Some(n) = info.get("name").and_then(Value::as_str) {
                        client.raw_name = n.trim().to_string();
                    }
                    if let Some(v) = info.get("version").and_then(Value::as_str) {
                        client.version = v.trim().to_string();
                    }
                }
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {
                            "tools": {}
                        },
                        "serverInfo": {
                            "name": "meigit-mcp",
                            "version": "0.1.0"
                        }
                    }
                })
            }
            "ping" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {}
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": tool_definitions()
                }
            }),
            "tools/call" => {
                let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                match call_tool(name, &args, &client) {
                    Ok(text) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": text }],
                            "isError": false
                        }
                    }),
                    Err(err) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": err }],
                            "isError": true
                        }
                    }),
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32601,
                    "message": format!("Method not found: {method}")
                }
            }),
        };

        send_json(&mut out, &response);
    }
}
