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

fn call_tool(name: &str, args: &Value) -> Result<String, String> {
    let mut profile = load_profile()?;
    profile.display_name = Some("AI (via MCP)".to_string());
    match name {
        "vps_list_projects" => {
            let list = ssh_workspace::ssh_list_projects(&profile)?;
            serde_json::to_string_pretty(&list).map_err(|e| e.to_string())
        }
        "vps_list_files" => {
            let project_path = args
                .get("project_path")
                .and_then(Value::as_str)
                .ok_or("Thiếu tham số project_path")?;
            let files = ssh_workspace::ssh_list_files(&profile, project_path)?;
            serde_json::to_string_pretty(&files).map_err(|e| e.to_string())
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
            ssh_workspace::ssh_read_file(&profile, project_path, rel_path)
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
            ssh_workspace::ssh_write_file(&profile, project_path, rel_path, content)?;
            Ok(format!("Đã ghi thành công {rel_path} vào {project_path} trên VPS."))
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
            let res = ssh_workspace::ssh_run_command(&profile, project_path, command)?;
            serde_json::to_string_pretty(&res).map_err(|e| e.to_string())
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
            "initialize" => json!({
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
            }),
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
                match call_tool(name, &args) {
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
