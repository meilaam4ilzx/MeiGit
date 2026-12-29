#![recursion_limit = "512"]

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
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
        })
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

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("Thiếu tham số {key}"))
}

fn opt_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str).filter(|s| !s.trim().is_empty())
}

fn opt_u64(args: &Value, key: &str) -> Option<u64> {
    args.get(key).and_then(Value::as_u64)
}

fn opt_bool(args: &Value, key: &str) -> bool {
    args.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn to_json_text<T: serde::Serialize>(val: &T) -> Result<String, String> {
    serde_json::to_string_pretty(val).map_err(|e| e.to_string())
}

fn redact_url(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        return "(trống)".to_string();
    }
    if let Some(idx) = t.find("://") {
        let rest = &t[idx + 3..];
        let host = rest.split('/').next().unwrap_or("");
        return format!("{}://{host}/***", &t[..idx]);
    }
    "***".to_string()
}

fn tool_definitions() -> Value {
    json!([
        // --- Projects & Files ---
        {
            "name": "vps_list_projects",
            "description": "Liệt kê tất cả thư mục dự án trên VPS SSH (kèm is_git, runnable, start_hint).",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "vps_list_files",
            "description": "Liệt kê các tệp trong một project trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": { "project_path": { "type": "string" } },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_read_file",
            "description": "Đọc nội dung tệp văn bản (tối đa 512 KB) trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "rel_path": { "type": "string" }
                },
                "required": ["project_path", "rel_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_write_file",
            "description": "Ghi đè hoặc tạo mới tệp trên VPS (tự auto-commit nếu project có Git).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "rel_path": { "type": "string" },
                    "content": { "type": "string" }
                },
                "required": ["project_path", "rel_path", "content"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_mkdir",
            "description": "Tạo thư mục mới trong project trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "rel_path": { "type": "string" }
                },
                "required": ["project_path", "rel_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_rename",
            "description": "Đổi tên hoặc di chuyển tệp/thư mục trong project trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "old_rel": { "type": "string" },
                    "new_rel": { "type": "string" }
                },
                "required": ["project_path", "old_rel", "new_rel"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_copy",
            "description": "Sao chép tệp hoặc thư mục trong project trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "src_rel": { "type": "string" },
                    "dst_rel": { "type": "string" }
                },
                "required": ["project_path", "src_rel", "dst_rel"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_delete",
            "description": "Xóa tệp hoặc thư mục trong project trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "rel_path": { "type": "string" }
                },
                "required": ["project_path", "rel_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_search",
            "description": "Tìm kiếm văn bản toàn bộ tệp trong project trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "query": { "type": "string" }
                },
                "required": ["project_path", "query"],
                "additionalProperties": false
            }
        },
        // --- Shell, Processes & Server Monitor ---
        {
            "name": "vps_run_command",
            "description": "Chạy một lệnh shell bên trong thư mục project trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "command": { "type": "string" }
                },
                "required": ["project_path", "command"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_server_metrics",
            "description": "Xem tài nguyên VPS hiện tại (CPU, RAM, Disk, Network I/O, uptime, Node version).",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "vps_list_processes",
            "description": "Liệt kê các tiến trình đang chạy trên VPS (PID, CPU, MEM, CWD, CMD).",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "vps_start_process",
            "description": "Chạy nền một project trên VPS và trả về PID.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "command": { "type": "string" }
                },
                "required": ["project_path", "command"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_stop_process",
            "description": "Tắt một tiến trình trên VPS theo PID.",
            "inputSchema": {
                "type": "object",
                "properties": { "pid": { "type": "integer" } },
                "required": ["pid"],
                "additionalProperties": false
            }
        },
        // --- History & Members ---
        {
            "name": "vps_history_list",
            "description": "Đọc lịch sử hoạt động (bao gồm cả log MCP) trên toàn bộ VPS hoặc danh sách project.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_paths": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Bỏ trống để lấy tất cả project"
                    },
                    "only_mcp": { "type": "boolean" },
                    "limit": { "type": "integer" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "vps_activity_list",
            "description": "Đọc lịch sử hoạt động của riêng một project trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": { "project_path": { "type": "string" } },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_members_list",
            "description": "Xem danh sách lịch sử thành viên đã đăng nhập vào VPS.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        // --- Git ---
        {
            "name": "vps_git_init",
            "description": "Bật Git tracking (git init) cho một project trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": { "project_path": { "type": "string" } },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_git_status",
            "description": "Xem git status của project trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": { "project_path": { "type": "string" } },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_git_diff",
            "description": "Xem git diff của một tệp trong project trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "rel_path": { "type": "string" }
                },
                "required": ["project_path", "rel_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_git_commit_all",
            "description": "Stage toàn bộ thay đổi và commit trong project trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "message": { "type": "string" }
                },
                "required": ["project_path", "message"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_git_history",
            "description": "Xem lịch sử commit chi tiết (kèm số file, +insertions/-deletions) trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "limit": { "type": "integer" }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_git_file_history",
            "description": "Xem lịch sử commit của riêng một tệp trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "rel_path": { "type": "string" }
                },
                "required": ["project_path", "rel_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_git_commit_detail",
            "description": "Xem chi tiết một commit (files + full diff) trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "oid": { "type": "string" }
                },
                "required": ["project_path", "oid"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_git_revert_commit",
            "description": "Revert một commit trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "oid": { "type": "string" }
                },
                "required": ["project_path", "oid"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_git_restore_file_at",
            "description": "Khôi phục một tệp về đúng trạng thái tại commit oid trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "oid": { "type": "string" },
                    "rel_path": { "type": "string" }
                },
                "required": ["project_path", "oid", "rel_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_git_blame",
            "description": "Xem git blame từng dòng của một tệp trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "rel_path": { "type": "string" }
                },
                "required": ["project_path", "rel_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_git_branches",
            "description": "Liệt kê các nhánh Git và nhánh hiện tại trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": { "project_path": { "type": "string" } },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_git_branch_action",
            "description": "Thao tác nhánh Git: create, checkout, merge, hoặc delete.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "action": { "type": "string", "enum": ["create", "checkout", "merge", "delete"] },
                    "name": { "type": "string" }
                },
                "required": ["project_path", "action", "name"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_git_stash",
            "description": "Quản lý Git stash: list, save, hoặc pop.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "action": { "type": "string", "enum": ["list", "save", "pop"] },
                    "message": { "type": "string" },
                    "stash_ref": { "type": "string" }
                },
                "required": ["project_path", "action"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_git_tags",
            "description": "Liệt kê tag hoặc tạo release tag kèm nén .tar.gz.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "action": { "type": "string", "enum": ["list", "create_release"] },
                    "tag_name": { "type": "string" },
                    "message": { "type": "string" }
                },
                "required": ["project_path", "action"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_git_commit_comments",
            "description": "Xem hoặc thêm bình luận review dưới một commit.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "oid": { "type": "string" },
                    "action": { "type": "string", "enum": ["list", "add"] },
                    "body": { "type": "string" }
                },
                "required": ["project_path", "oid", "action"],
                "additionalProperties": false
            }
        },
        // --- Backups ---
        {
            "name": "vps_backup_list",
            "description": "Liệt kê các bản sao lưu .tar.gz của project trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": { "project_path": { "type": "string" } },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_backup_create",
            "description": "Tạo bản sao lưu .tar.gz mới cho project trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "label": { "type": "string" }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_backup_files",
            "description": "Liệt kê các tệp bên trong một bản sao lưu .tar.gz.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "archive_name": { "type": "string" }
                },
                "required": ["project_path", "archive_name"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_backup_restore",
            "description": "Khôi phục toàn bộ bản sao lưu .tar.gz hoặc khôi phục lẻ 1 tệp (nếu truyền rel_path).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "archive_name": { "type": "string" },
                    "rel_path": { "type": "string" }
                },
                "required": ["project_path", "archive_name"],
                "additionalProperties": false
            }
        },
        // --- Issues / Tasks ---
        {
            "name": "vps_issues_list",
            "description": "Liệt kê các Task/Issue của project trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": { "project_path": { "type": "string" } },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_issue_create",
            "description": "Tạo Task/Issue mới trong project trên VPS.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "title": { "type": "string" },
                    "body": { "type": "string" },
                    "label": { "type": "string" },
                    "assignee": { "type": "string" }
                },
                "required": ["project_path", "title"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_issue_update",
            "description": "Cập nhật trạng thái và/hoặc thêm bình luận cho một Task/Issue.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "id": { "type": "integer" },
                    "status": { "type": "string" },
                    "comment": { "type": "string" }
                },
                "required": ["project_path", "id"],
                "additionalProperties": false
            }
        },
        // --- Rules, Webhook & .env ---
        {
            "name": "vps_rules_get",
            "description": "Đọc cấu hình Soft-Lock và Discord Webhook của project.",
            "inputSchema": {
                "type": "object",
                "properties": { "project_path": { "type": "string" } },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_rules_save",
            "description": "Lưu danh sách đường dẫn Soft-Lock và cấu hình Discord Webhook của project.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "locked_paths": { "type": "array", "items": { "type": "string" } },
                    "webhook_url": { "type": "string" },
                    "webhook_enabled": { "type": "boolean" }
                },
                "required": ["project_path", "locked_paths"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_webhook_test",
            "description": "Gửi tin nhắn thử tới Discord Webhook.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "webhook_url": { "type": "string" }
                },
                "required": ["project_path", "webhook_url"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_env_read",
            "description": "Đọc các biến trong tệp .env của project (log history chỉ ghi tên key, không ghi value).",
            "inputSchema": {
                "type": "object",
                "properties": { "project_path": { "type": "string" } },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "vps_env_save",
            "description": "Ghi các cặp key/value vào tệp .env của project (log history chỉ ghi tên key, không ghi value).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string" },
                    "pairs": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "key": { "type": "string" },
                                "value": { "type": "string" }
                            },
                            "required": ["key", "value"],
                            "additionalProperties": false
                        }
                    }
                },
                "required": ["project_path", "pairs"],
                "additionalProperties": false
            }
        }
    ])
}

fn call_tool(name: &str, args: &Value, client: &McpClientIdentity) -> Result<String, String> {
    let mut profile = load_profile()?;
    let (actor, meta) = resolve_actor_and_meta(&profile, client);
    profile.display_name = Some(actor);
    let with_meta = |body: String| format!("{meta}\n\n{body}");

    let log_proj = |project_path: &str, action: &str, target: &str, body: String| {
        let _ = ssh_workspace::append_activity_full(
            &profile,
            project_path,
            action,
            target,
            &with_meta(body),
            "",
            "mcp",
        );
    };
    let log_global = |action: &str, target: &str, body: String| {
        let _ = ssh_workspace::append_global_mcp_activity(
            &profile,
            action,
            target,
            &with_meta(body),
        );
    };

    match name {
        // --- Projects & Files ---
        "vps_list_projects" => match ssh_workspace::ssh_list_projects(&profile) {
            Ok(list) => {
                let names: Vec<String> = list.iter().map(|p| p.name.clone()).collect();
                log_global(
                    "mcp-projects",
                    &format!("list_projects ({})", list.len()),
                    format!("Liệt kê {} thư mục dự án:\n{}", list.len(), names.join("\n")),
                );
                to_json_text(&list)
            }
            Err(e) => {
                log_global("mcp-error", "list_projects", format!("Lỗi vps_list_projects:\n{e}"));
                Err(e)
            }
        },
        "vps_list_files" => {
            let pp = req_str(args, "project_path")?;
            match ssh_workspace::ssh_list_files(&profile, pp) {
                Ok(files) => {
                    let preview: Vec<&str> = files.iter().take(40).map(|s| s.as_str()).collect();
                    let extra = if files.len() > 40 {
                        format!("\n… (+{} tệp khác)", files.len() - 40)
                    } else {
                        String::new()
                    };
                    log_proj(
                        pp,
                        "mcp-list",
                        &format!("list_files ({})", files.len()),
                        format!("Liệt kê {} tệp trong {pp}:\n{}{extra}", files.len(), preview.join("\n")),
                    );
                    to_json_text(&files)
                }
                Err(e) => {
                    log_proj(pp, "mcp-error", "list_files", format!("Lỗi vps_list_files:\n{e}"));
                    Err(e)
                }
            }
        }
        "vps_read_file" => {
            let pp = req_str(args, "project_path")?;
            let rp = req_str(args, "rel_path")?;
            match ssh_workspace::ssh_read_file(&profile, pp, rp) {
                Ok(content) => {
                    let lines = content.lines().count();
                    let bytes = content.len();
                    let snippet = ssh_workspace::truncate_chars(&content, 800);
                    log_proj(
                        pp,
                        "mcp-read",
                        rp,
                        format!("Đọc `{rp}` ({lines} dòng, {bytes} bytes)\n\n--- preview ---\n{snippet}"),
                    );
                    Ok(content)
                }
                Err(e) => {
                    log_proj(pp, "mcp-error", rp, format!("Lỗi vps_read_file `{rp}`:\n{e}"));
                    Err(e)
                }
            }
        }
        "vps_write_file" => {
            let pp = req_str(args, "project_path")?;
            let rp = req_str(args, "rel_path")?;
            let content = req_str(args, "content")?;
            match ssh_workspace::ssh_write_file_with_source(&profile, pp, rp, content, "mcp") {
                Ok(oid) => {
                    if oid.is_empty() {
                        Ok(format!("Đã ghi thành công {rp} vào {pp} trên VPS."))
                    } else {
                        Ok(format!("Đã ghi thành công {rp} vào {pp} trên VPS (commit {oid})."))
                    }
                }
                Err(e) => {
                    log_proj(pp, "mcp-error", rp, format!("Lỗi vps_write_file `{rp}`:\n{e}"));
                    Err(e)
                }
            }
        }
        "vps_mkdir" => {
            let pp = req_str(args, "project_path")?;
            let rp = req_str(args, "rel_path")?;
            match ssh_workspace::ssh_mkdir(&profile, pp, rp) {
                Ok(()) => {
                    log_proj(pp, "mcp-mkdir", rp, format!("Tạo thư mục `{rp}`"));
                    Ok(format!("Đã tạo thư mục {rp}."))
                }
                Err(e) => {
                    log_proj(pp, "mcp-error", rp, format!("Lỗi vps_mkdir `{rp}`:\n{e}"));
                    Err(e)
                }
            }
        }
        "vps_rename" => {
            let pp = req_str(args, "project_path")?;
            let old_rel = req_str(args, "old_rel")?;
            let new_rel = req_str(args, "new_rel")?;
            match ssh_workspace::ssh_rename(&profile, pp, old_rel, new_rel) {
                Ok(()) => {
                    let target = format!("{old_rel} -> {new_rel}");
                    log_proj(pp, "mcp-rename", &target, format!("Đổi tên/di chuyển: {target}"));
                    Ok(format!("Đã đổi tên {target}."))
                }
                Err(e) => {
                    log_proj(pp, "mcp-error", old_rel, format!("Lỗi vps_rename:\n{e}"));
                    Err(e)
                }
            }
        }
        "vps_copy" => {
            let pp = req_str(args, "project_path")?;
            let src = req_str(args, "src_rel")?;
            let dst = req_str(args, "dst_rel")?;
            match ssh_workspace::ssh_copy(&profile, pp, src, dst) {
                Ok(()) => {
                    let target = format!("{src} -> {dst}");
                    log_proj(pp, "mcp-copy", &target, format!("Sao chép: {target}"));
                    Ok(format!("Đã sao chép {target}."))
                }
                Err(e) => {
                    log_proj(pp, "mcp-error", src, format!("Lỗi vps_copy:\n{e}"));
                    Err(e)
                }
            }
        }
        "vps_delete" => {
            let pp = req_str(args, "project_path")?;
            let rp = req_str(args, "rel_path")?;
            match ssh_workspace::ssh_delete(&profile, pp, rp) {
                Ok(()) => {
                    log_proj(pp, "delete", rp, format!("MCP đã xóa `{rp}`"));
                    Ok(format!("Đã xóa {rp}."))
                }
                Err(e) => {
                    log_proj(pp, "mcp-error", rp, format!("Lỗi vps_delete `{rp}`:\n{e}"));
                    Err(e)
                }
            }
        }
        "vps_search" => {
            let pp = req_str(args, "project_path")?;
            let q = req_str(args, "query")?;
            match ssh_workspace::ssh_search(&profile, pp, q) {
                Ok(hits) => {
                    log_proj(
                        pp,
                        "mcp-search",
                        q,
                        format!("Tìm `{q}`: {} kết quả", hits.len()),
                    );
                    to_json_text(&hits)
                }
                Err(e) => {
                    log_proj(pp, "mcp-error", q, format!("Lỗi vps_search `{q}`:\n{e}"));
                    Err(e)
                }
            }
        }

        // --- Shell, Processes & Monitor ---
        "vps_run_command" => {
            let pp = req_str(args, "project_path")?;
            let command = req_str(args, "command")?;
            let cmd_one_line: String = command
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(140)
                .collect();
            match ssh_workspace::ssh_run_command(&profile, pp, command) {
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
                    log_proj(pp, "mcp-cmd", &cmd_one_line, body);
                    to_json_text(&res)
                }
                Err(e) => {
                    log_proj(pp, "mcp-error", &cmd_one_line, format!("$ {command}\nLỗi SSH:\n{e}"));
                    Err(e)
                }
            }
        }
        "vps_server_metrics" => match ssh_workspace::ssh_server_metrics(&profile) {
            Ok(m) => {
                log_global(
                    "mcp-monitor",
                    "server_metrics",
                    format!(
                        "CPU: {:.1}% | RAM: {}/{} MB | Disk: {:.1}/{:.1} GB | Uptime: {} | Node: {}",
                        m.cpu_pct, m.mem_used_mb, m.mem_total_mb, m.disk_used_gb, m.disk_total_gb, m.uptime, m.node_version
                    ),
                );
                to_json_text(&m)
            }
            Err(e) => {
                log_global("mcp-error", "server_metrics", format!("Lỗi:\n{e}"));
                Err(e)
            }
        },
        "vps_list_processes" => match ssh_workspace::ssh_list_processes(&profile) {
            Ok(list) => {
                log_global(
                    "mcp-proc",
                    &format!("list_processes ({})", list.len()),
                    format!("Đang chạy {} tiến trình", list.len()),
                );
                to_json_text(&list)
            }
            Err(e) => {
                log_global("mcp-error", "list_processes", format!("Lỗi:\n{e}"));
                Err(e)
            }
        },
        "vps_start_process" => {
            let pp = req_str(args, "project_path")?;
            let cmd = req_str(args, "command")?;
            match ssh_workspace::ssh_start_process(&profile, pp, cmd) {
                Ok(pid) => {
                    log_proj(pp, "mcp-proc", &format!("start PID {pid}: {cmd}"), format!("Đã bật `{cmd}` (PID {pid})"));
                    to_json_text(&json!({ "pid": pid, "command": cmd }))
                }
                Err(e) => {
                    log_proj(pp, "mcp-error", cmd, format!("Lỗi vps_start_process `{cmd}`:\n{e}"));
                    Err(e)
                }
            }
        }
        "vps_stop_process" => {
            let pid = opt_u64(args, "pid").ok_or("Thiếu tham số pid")? as u32;
            match ssh_workspace::ssh_stop_process(&profile, pid) {
                Ok(()) => {
                    log_global("mcp-proc", &format!("stop PID {pid}"), format!("Đã dừng tiến trình PID {pid}"));
                    Ok(format!("Đã dừng PID {pid}."))
                }
                Err(e) => {
                    log_global("mcp-error", &format!("stop PID {pid}"), format!("Lỗi:\n{e}"));
                    Err(e)
                }
            }
        }

        // --- History & Members ---
        "vps_history_list" => {
            let paths: Vec<String> = match args.get("project_paths").and_then(Value::as_array) {
                Some(arr) if !arr.is_empty() => arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect(),
                _ => ssh_workspace::ssh_list_projects(&profile)?
                    .into_iter()
                    .map(|p| p.path)
                    .collect(),
            };
            let only_mcp = opt_bool(args, "only_mcp");
            let limit = opt_u64(args, "limit").unwrap_or(50) as usize;
            let mut list = ssh_workspace::ssh_history_all(&profile, &paths)?;
            if only_mcp {
                list.retain(|e| e.source == "mcp" || e.action.starts_with("mcp") || e.actor.to_lowercase().contains("mcp"));
            }
            list.truncate(limit.min(250));
            log_global(
                "mcp-read",
                &format!("history_list ({})", list.len()),
                format!("Đọc {} dòng History (only_mcp={only_mcp})", list.len()),
            );
            to_json_text(&list)
        }
        "vps_activity_list" => {
            let pp = req_str(args, "project_path")?;
            let list = ssh_workspace::ssh_activity_list(&profile, pp)?;
            log_proj(pp, "mcp-read", &format!("activity_list ({})", list.len()), format!("Đọc {} dòng activity", list.len()));
            to_json_text(&list)
        }
        "vps_members_list" => {
            let list = ssh_workspace::ssh_list_member_logins(&profile)?;
            log_global("mcp-read", &format!("members_list ({})", list.len()), format!("Đọc {} lượt đăng nhập", list.len()));
            to_json_text(&list)
        }

        // --- Git ---
        "vps_git_init" => {
            let pp = req_str(args, "project_path")?;
            ssh_workspace::ssh_git_init(&profile, pp)?;
            log_proj(pp, "mcp-git", "git init", "Đã bật Git tracking".into());
            Ok("Đã bật Git tracking.".into())
        }
        "vps_git_status" => {
            let pp = req_str(args, "project_path")?;
            let st = ssh_workspace::ssh_git_status(&profile, pp)?;
            log_proj(pp, "mcp-git", &format!("git status ({})", st.len()), format!("{} tệp thay đổi", st.len()));
            to_json_text(&st)
        }
        "vps_git_diff" => {
            let pp = req_str(args, "project_path")?;
            let rp = req_str(args, "rel_path")?;
            let diff = ssh_workspace::ssh_git_diff(&profile, pp, rp)?;
            log_proj(pp, "mcp-git", &format!("git diff {rp}"), format!("Đọc diff của `{rp}` ({} bytes)", diff.len()));
            Ok(diff)
        }
        "vps_git_commit_all" => {
            let pp = req_str(args, "project_path")?;
            let msg = req_str(args, "message")?;
            let full_msg = if msg.trim_start().starts_with("[MCP]") {
                msg.to_string()
            } else {
                format!("[MCP] {msg}")
            };
            let hash = ssh_workspace::ssh_git_commit_all(&profile, pp, &full_msg)?;
            log_proj(pp, "mcp-git", &format!("commit {hash}: {msg}"), format!("Commit `{hash}`: {full_msg}"));
            Ok(format!("Đã commit {hash}."))
        }
        "vps_git_history" => {
            let pp = req_str(args, "project_path")?;
            let limit = opt_u64(args, "limit").unwrap_or(30) as usize;
            let list = ssh_workspace::ssh_git_history_rich(&profile, pp, limit.min(200))?;
            log_proj(pp, "mcp-git", &format!("git log ({})", list.len()), format!("Đọc {} commits", list.len()));
            to_json_text(&list)
        }
        "vps_git_file_history" => {
            let pp = req_str(args, "project_path")?;
            let rp = req_str(args, "rel_path")?;
            let list = ssh_workspace::ssh_git_file_history(&profile, pp, rp)?;
            log_proj(pp, "mcp-git", &format!("file history {rp}"), format!("{} commits", list.len()));
            to_json_text(&list)
        }
        "vps_git_commit_detail" => {
            let pp = req_str(args, "project_path")?;
            let oid = req_str(args, "oid")?;
            let d = ssh_workspace::ssh_git_commit_detail(&profile, pp, oid)?;
            log_proj(pp, "mcp-git", &format!("show {oid}"), format!("{} ({} files)", d.subject, d.files.len()));
            to_json_text(&d)
        }
        "vps_git_revert_commit" => {
            let pp = req_str(args, "project_path")?;
            let oid = req_str(args, "oid")?;
            ssh_workspace::ssh_git_revert_commit(&profile, pp, oid)?;
            log_proj(pp, "mcp-git", &format!("revert {oid}"), format!("Đã revert commit {oid}"));
            Ok(format!("Đã revert {oid}."))
        }
        "vps_git_restore_file_at" => {
            let pp = req_str(args, "project_path")?;
            let oid = req_str(args, "oid")?;
            let rp = req_str(args, "rel_path")?;
            ssh_workspace::ssh_git_restore_file_at(&profile, pp, oid, rp)?;
            log_proj(pp, "mcp-git", &format!("restore {rp} @{oid}"), format!("Khôi phục `{rp}` về `{oid}`"));
            Ok(format!("Đã khôi phục {rp} về {oid}."))
        }
        "vps_git_blame" => {
            let pp = req_str(args, "project_path")?;
            let rp = req_str(args, "rel_path")?;
            let lines = ssh_workspace::ssh_git_blame(&profile, pp, rp)?;
            log_proj(pp, "mcp-git", &format!("blame {rp}"), format!("Đọc blame {} dòng", lines.len()));
            to_json_text(&lines)
        }
        "vps_git_branches" => {
            let pp = req_str(args, "project_path")?;
            let info = ssh_workspace::ssh_git_branches(&profile, pp)?;
            log_proj(pp, "mcp-git", "branches", format!("current={} ({} branches)", info.current, info.branches.len()));
            to_json_text(&info)
        }
        "vps_git_branch_action" => {
            let pp = req_str(args, "project_path")?;
            let act = req_str(args, "action")?;
            let bname = req_str(args, "name")?;
            match act {
                "create" => {
                    ssh_workspace::ssh_git_create_branch(&profile, pp, bname)?;
                    log_proj(pp, "mcp-git", &format!("branch create {bname}"), format!("Tạo nhánh `{bname}`"));
                    Ok(format!("Đã tạo nhánh {bname}."))
                }
                "checkout" => {
                    ssh_workspace::ssh_git_checkout_branch(&profile, pp, bname)?;
                    log_proj(pp, "mcp-git", &format!("checkout {bname}"), format!("Chuyển sang nhánh `{bname}`"));
                    Ok(format!("Đã chuyển sang nhánh {bname}."))
                }
                "merge" => {
                    let out = ssh_workspace::ssh_git_merge_branch(&profile, pp, bname)?;
                    log_proj(pp, "mcp-git", &format!("merge {bname}"), out.clone());
                    Ok(out)
                }
                "delete" => {
                    ssh_workspace::ssh_git_delete_branch(&profile, pp, bname)?;
                    log_proj(pp, "mcp-git", &format!("branch delete {bname}"), format!("Xóa nhánh `{bname}`"));
                    Ok(format!("Đã xóa nhánh {bname}."))
                }
                other => Err(format!("action không hợp lệ: {other}")),
            }
        }
        "vps_git_stash" => {
            let pp = req_str(args, "project_path")?;
            let act = req_str(args, "action")?;
            match act {
                "list" => {
                    let list = ssh_workspace::ssh_git_stash_list(&profile, pp)?;
                    log_proj(pp, "mcp-git", "stash list", format!("{} stash", list.len()));
                    to_json_text(&list)
                }
                "save" => {
                    let msg = opt_str(args, "message").unwrap_or("MCP stash");
                    ssh_workspace::ssh_git_stash_save(&profile, pp, msg)?;
                    log_proj(pp, "mcp-git", &format!("stash save: {msg}"), format!("Lưu stash: {msg}"));
                    Ok("Đã lưu stash.".into())
                }
                "pop" => {
                    let r = opt_str(args, "stash_ref").unwrap_or("stash@{0}");
                    ssh_workspace::ssh_git_stash_pop(&profile, pp, r)?;
                    log_proj(pp, "mcp-git", &format!("stash pop {r}"), format!("Đã pop {r}"));
                    Ok(format!("Đã pop {r}."))
                }
                other => Err(format!("action không hợp lệ: {other}")),
            }
        }
        "vps_git_tags" => {
            let pp = req_str(args, "project_path")?;
            let act = req_str(args, "action")?;
            match act {
                "list" => {
                    let list = ssh_workspace::ssh_git_tags_list(&profile, pp)?;
                    log_proj(pp, "mcp-git", "tags list", format!("{} tags", list.len()));
                    to_json_text(&list)
                }
                "create_release" => {
                    let tag = req_str(args, "tag_name")?;
                    let msg = opt_str(args, "message").unwrap_or(tag);
                    let arc = ssh_workspace::ssh_git_create_release(&profile, pp, tag, msg)?;
                    log_proj(pp, "mcp-git", &format!("release {tag}"), format!("Tạo release `{tag}` ({arc})"));
                    Ok(format!("Đã tạo release {tag} ({arc})."))
                }
                other => Err(format!("action không hợp lệ: {other}")),
            }
        }
        "vps_git_commit_comments" => {
            let pp = req_str(args, "project_path")?;
            let oid = req_str(args, "oid")?;
            let act = req_str(args, "action")?;
            match act {
                "list" => {
                    let list = ssh_workspace::ssh_commit_comments_list(&profile, pp, oid)?;
                    log_proj(pp, "mcp-git", &format!("comments {oid}"), format!("{} comments", list.len()));
                    to_json_text(&list)
                }
                "add" => {
                    let body = req_str(args, "body")?;
                    ssh_workspace::ssh_commit_comment_add(&profile, pp, oid, body)?;
                    log_proj(pp, "mcp-git", &format!("comment {oid}"), body.to_string());
                    Ok("Đã thêm comment review.".into())
                }
                other => Err(format!("action không hợp lệ: {other}")),
            }
        }

        // --- Backups ---
        "vps_backup_list" => {
            let pp = req_str(args, "project_path")?;
            let list = ssh_workspace::ssh_backup_list(&profile, pp)?;
            log_proj(pp, "mcp-backup", &format!("backup list ({})", list.len()), format!("{} bản sao lưu", list.len()));
            to_json_text(&list)
        }
        "vps_backup_create" => {
            let pp = req_str(args, "project_path")?;
            let label = opt_str(args, "label");
            let name = ssh_workspace::ssh_backup_create(&profile, pp, label)?;
            log_proj(pp, "mcp-backup", &name, format!("Tạo backup `{name}`"));
            Ok(format!("Đã tạo backup {name}."))
        }
        "vps_backup_files" => {
            let pp = req_str(args, "project_path")?;
            let archive = req_str(args, "archive_name")?;
            let files = ssh_workspace::ssh_backup_files(&profile, pp, archive)?;
            log_proj(pp, "mcp-backup", archive, format!("Xem {} tệp trong `{archive}`", files.len()));
            to_json_text(&files)
        }
        "vps_backup_restore" => {
            let pp = req_str(args, "project_path")?;
            let archive = req_str(args, "archive_name")?;
            if let Some(rp) = opt_str(args, "rel_path") {
                ssh_workspace::ssh_backup_restore_file(&profile, pp, archive, rp)?;
                log_proj(pp, "mcp-backup", &format!("restore {rp} ({archive})"), format!("Khôi phục lẻ `{rp}` từ `{archive}`"));
                Ok(format!("Đã khôi phục {rp} từ {archive}."))
            } else {
                ssh_workspace::ssh_backup_restore(&profile, pp, archive)?;
                log_proj(pp, "mcp-backup", &format!("restore {archive}"), format!("Khôi phục toàn bộ từ `{archive}`"));
                Ok(format!("Đã khôi phục từ {archive}."))
            }
        }

        // --- Issues / Tasks ---
        "vps_issues_list" => {
            let pp = req_str(args, "project_path")?;
            let list = ssh_workspace::ssh_issues_list(&profile, pp)?;
            log_proj(pp, "mcp-issue", &format!("issues list ({})", list.len()), format!("{} tasks", list.len()));
            to_json_text(&list)
        }
        "vps_issue_create" => {
            let pp = req_str(args, "project_path")?;
            let title = req_str(args, "title")?;
            let body = opt_str(args, "body").unwrap_or("");
            let label = opt_str(args, "label").unwrap_or("task");
            let assignee = opt_str(args, "assignee").unwrap_or("");
            let iss = ssh_workspace::ssh_issue_create(&profile, pp, title, body, label, assignee)?;
            log_proj(pp, "mcp-issue", &format!("#{} {title}", iss.id), format!("Tạo task #{}: {title}\n{body}", iss.id));
            to_json_text(&iss)
        }
        "vps_issue_update" => {
            let pp = req_str(args, "project_path")?;
            let id = opt_u64(args, "id").ok_or("Thiếu tham số id")?;
            let mut notes = Vec::new();
            if let Some(st) = opt_str(args, "status") {
                ssh_workspace::ssh_issue_update_status(&profile, pp, id, st)?;
                notes.push(format!("status -> {st}"));
            }
            if let Some(cm) = opt_str(args, "comment") {
                ssh_workspace::ssh_issue_comment(&profile, pp, id, cm)?;
                notes.push(format!("comment: {cm}"));
            }
            if notes.is_empty() {
                return Err("Cần truyền ít nhất status hoặc comment.".into());
            }
            log_proj(pp, "mcp-issue", &format!("#{id} {}", notes.join(", ")), notes.join("\n"));
            Ok(format!("Đã cập nhật task #{id}."))
        }

        // --- Rules, Webhook & .env ---
        "vps_rules_get" => {
            let pp = req_str(args, "project_path")?;
            let r = ssh_workspace::ssh_rules_get(&profile, pp)?;
            log_proj(
                pp,
                "mcp-rules",
                "rules_get",
                format!("locked: {}, webhook_enabled: {}", r.locked_paths.len(), r.webhook_enabled),
            );
            to_json_text(&r)
        }
        "vps_rules_save" => {
            let pp = req_str(args, "project_path")?;
            let locked_paths: Vec<String> = args
                .get("locked_paths")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).map(String::from).collect())
                .unwrap_or_default();
            let prev = ssh_workspace::ssh_rules_get(&profile, pp).unwrap_or(ssh_workspace::SshProjectRules {
                locked_paths: Vec::new(),
                webhook_url: String::new(),
                webhook_enabled: false,
            });
            let webhook_url = opt_str(args, "webhook_url")
                .map(String::from)
                .unwrap_or(prev.webhook_url);
            let webhook_enabled = args
                .get("webhook_enabled")
                .and_then(Value::as_bool)
                .unwrap_or(prev.webhook_enabled);
            let rules = ssh_workspace::SshProjectRules {
                locked_paths,
                webhook_url,
                webhook_enabled,
            };
            ssh_workspace::ssh_rules_save(&profile, pp, &rules)?;
            log_proj(
                pp,
                "mcp-rules",
                "rules_save",
                format!(
                    "locked_paths: {:?}\nwebhook_enabled: {}\nwebhook: {}",
                    rules.locked_paths,
                    rules.webhook_enabled,
                    redact_url(&rules.webhook_url)
                ),
            );
            Ok("Đã lưu rules.".into())
        }
        "vps_webhook_test" => {
            let pp = req_str(args, "project_path")?;
            let url = req_str(args, "webhook_url")?;
            ssh_workspace::ssh_webhook_test(&profile, pp, url)?;
            log_proj(pp, "mcp-rules", "webhook_test", format!("Đã test webhook {}", redact_url(url)));
            Ok("Đã gửi webhook test.".into())
        }
        "vps_env_read" => {
            let pp = req_str(args, "project_path")?;
            let pairs = ssh_workspace::ssh_env_read(&profile, pp)?;
            let keys: Vec<&str> = pairs.iter().map(|p| p.key.as_str()).collect();
            log_proj(
                pp,
                "mcp-env",
                &format!("env_read ({} keys)", keys.len()),
                format!("Keys (values hidden): {}", keys.join(", ")),
            );
            to_json_text(&pairs)
        }
        "vps_env_save" => {
            let pp = req_str(args, "project_path")?;
            let arr = args
                .get("pairs")
                .and_then(Value::as_array)
                .ok_or("Thiếu tham số pairs")?;
            let pairs: Vec<ssh_workspace::SshEnvPair> = arr
                .iter()
                .filter_map(|v| serde_json::from_value(v.clone()).ok())
                .collect();
            let keys: Vec<&str> = pairs.iter().map(|p| p.key.as_str()).collect();
            ssh_workspace::ssh_env_save(&profile, pp, &pairs)?;
            log_proj(
                pp,
                "mcp-env",
                &format!("env_save ({} keys)", keys.len()),
                format!("Updated keys (values hidden): {}", keys.join(", ")),
            );
            Ok(format!("Đã lưu {} biến .env.", pairs.len()))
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
                        "capabilities": { "tools": {} },
                        "serverInfo": {
                            "name": "meigit-mcp",
                            "version": "0.2.0"
                        }
                    }
                })
            }
            "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": tool_definitions() }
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
                    Err(msg) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": msg }],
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
