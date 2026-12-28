use anyhow::{Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{Duration, Utc};
use ed25519_dalek::SigningKey;
use meigit_domain::activity::{
    format_action_id, ActionKind, ActivityEntry, ApprovalStatus, ACTIVITY_SCHEMA_VERSION,
    GENESIS_HASH,
};
use meigit_domain::github::{DeviceFlowPoll, DeviceFlowStart, GitHubUser, ProjectSummary, RepoMember};
use meigit_domain::invite::{encode_invite_key, generate_invite_secret_hex, hash_invite_secret, InvitePayload};
use meigit_domain::models::{ApprovalItem, MemberInfo, Role, SavePoint, SoftClaim};
use meigit_platform::atomic_write_bytes;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InviteRecord {
    id: String,
    secret_hash: String,
    display_name: String,
    role: Role,
    path_scopes: Vec<String>,
    requires_approval: bool,
    expires_at_utc: String,
    used: bool,
    revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TokenRecord {
    token_hash: String,
    member_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ServerState {
    project_id: String,
    project_name: String,
    git_remote_url: String,
    frozen: bool,
    rules_version: u64,
    next_seq: u64,
    last_entry_hash: String,
    server_signing_key_b64: String,
    owner_pubkey_b64: String,
    invites: Vec<InviteRecord>,
    tokens: Vec<TokenRecord>,
    members: BTreeMap<String, MemberInfo>,
    #[serde(default)]
    projects: BTreeMap<String, Vec<ProjectSummary>>,
    #[serde(default)]
    github_logins: BTreeMap<String, String>,
    claims: Vec<SoftClaim>,
    activity: Vec<ActivityEntry>,
    approvals: Vec<ApprovalItem>,
    save_points: Vec<SavePoint>,
    /// Internal shared secret required for `pre-receive` hook calls to `/v1/actions/allocate`.
    hook_secret_hash: String,
}

struct AppContext {
    state_path: PathBuf,
    state: Mutex<ServerState>,
    server_url: String,
}

impl AppContext {
    fn save(&self, state: &ServerState) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(state)?;
        atomic_write_bytes(&self.state_path, &bytes)?;
        Ok(())
    }

    fn signing_key(state: &ServerState) -> Result<SigningKey> {
        let raw = B64.decode(&state.server_signing_key_b64)?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid server signing key"))?;
        Ok(SigningKey::from_bytes(&arr))
    }

    fn auth_member<'a>(&self, req: &Request, state: &'a ServerState) -> Option<&'a MemberInfo> {
        let token = bearer_token(req)?;
        let hash = sha256_hex(&token);
        let rec = state.tokens.iter().find(|t| t.token_hash == hash)?;
        let member = state.members.get(&rec.member_id)?;
        if member.revoked {
            return None;
        }
        Some(member)
    }

    fn is_hook_authorized(&self, req: &Request, state: &ServerState) -> bool {
        let Some(token) = bearer_token(req) else {
            return false;
        };
        sha256_hex(&token) == state.hook_secret_hash
    }
}

fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

fn generate_token() -> String {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    format!("mgt_{}", hex::encode(b))
}

fn bearer_token(req: &Request) -> Option<String> {
    req.headers()
        .iter()
        .find(|h| h.field.equiv("Authorization"))
        .and_then(|h| h.value.as_str().strip_prefix("Bearer "))
        .map(str::to_string)
}

fn json_response(status: u16, value: serde_json::Value) -> Response<std::io::Cursor<Vec<u8>>> {
    let data = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
    let header = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
    Response::from_data(data)
        .with_status_code(StatusCode(status))
        .with_header(header)
}

fn read_json(req: &mut Request) -> Result<serde_json::Value> {
    let mut buf = Vec::new();
    req.as_reader().take(1024 * 1024).read_to_end(&mut buf)?;
    Ok(serde_json::from_slice(&buf)?)
}

fn load_or_init_state(state_path: &PathBuf) -> Result<(ServerState, Option<String>)> {
    if state_path.exists() {
        let raw = fs::read_to_string(state_path)?;
        return Ok((serde_json::from_str(&raw)?, None));
    }

    let server_key = SigningKey::generate(&mut OsRng);
    let hook_secret = generate_token();
    let bootstrap_secret = generate_invite_secret_hex();
    let project_id = std::env::var("MEIGIT_PROJECT_ID").unwrap_or_else(|_| "proj-main".into());
    let project_name = std::env::var("MEIGIT_PROJECT_NAME").unwrap_or_else(|_| "Private Project".into());
    let git_remote_url = std::env::var("MEIGIT_GIT_REMOTE_URL")
        .unwrap_or_else(|_| "https://git.example.com/team/project.git".into());
    let server_url = std::env::var("MEIGIT_PUBLIC_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:8787".into());
    let owner_pubkey_b64 = std::env::var("MEIGIT_OWNER_PUBKEY_B64").unwrap_or_default();

    let invite_key = encode_invite_key(&InvitePayload {
        server_url,
        project_id: project_id.clone(),
        nonce_hex: bootstrap_secret.clone(),
    });

    let state = ServerState {
        project_id,
        project_name,
        git_remote_url,
        frozen: false,
        rules_version: 1,
        next_seq: 1,
        last_entry_hash: GENESIS_HASH.into(),
        server_signing_key_b64: B64.encode(server_key.to_bytes()),
        owner_pubkey_b64,
        invites: vec![InviteRecord {
            id: Uuid::new_v4().to_string(),
            secret_hash: hash_invite_secret(&bootstrap_secret),
            display_name: "Owner".into(),
            role: Role::Owner,
            path_scopes: Vec::new(),
            requires_approval: false,
            expires_at_utc: (Utc::now() + Duration::days(7)).to_rfc3339(),
            used: false,
            revoked: false,
        }],
        tokens: Vec::new(),
        members: BTreeMap::new(),
        projects: BTreeMap::new(),
        github_logins: BTreeMap::new(),
        claims: Vec::new(),
        activity: Vec::new(),
        approvals: Vec::new(),
        save_points: Vec::new(),
        hook_secret_hash: sha256_hex(&hook_secret),
    };
    atomic_write_bytes(state_path, &serde_json::to_vec_pretty(&state)?)?;
    tracing::warn!(
        owner_invite_key = %invite_key,
        hook_secret = %hook_secret,
        "initialized new server state — store these securely (shown once)"
    );
    Ok((state, Some(invite_key)))
}

fn handle_request(ctx: &AppContext, req: &mut Request) -> Response<std::io::Cursor<Vec<u8>>> {
    let url = req.url().split('?').next().unwrap_or("/").to_string();
    let method = req.method().clone();

    if method == Method::Get && url == "/healthz" {
        return json_response(200, serde_json::json!({ "ok": true }));
    }

    // Option B: GitHub OAuth Device Flow proxied through meigit-server.
    if method == Method::Post && url == "/v1/auth/github/start" {
        let Ok(client_id) = std::env::var("GITHUB_CLIENT_ID") else {
            return json_response(
                503,
                serde_json::json!({ "error": "GITHUB_CLIENT_ID not configured on meigit-server" }),
            );
        };
        let resp = ureq::post("https://github.com/login/device/code")
            .set("Accept", "application/json")
            .send_form(&[("client_id", client_id.as_str()), ("scope", "read:user repo")]);
        let Ok(ok_resp) = resp else {
            return json_response(502, serde_json::json!({ "error": "github_device_start_failed" }));
        };
        let Ok(v) = ok_resp.into_json::<serde_json::Value>() else {
            return json_response(502, serde_json::json!({ "error": "github_bad_response" }));
        };
        let start = DeviceFlowStart {
            device_code: v.get("device_code").and_then(|x| x.as_str()).unwrap_or("").into(),
            user_code: v.get("user_code").and_then(|x| x.as_str()).unwrap_or("").into(),
            verification_uri: v
                .get("verification_uri")
                .and_then(|x| x.as_str())
                .unwrap_or("https://github.com/login/device")
                .into(),
            expires_in_secs: v.get("expires_in").and_then(|x| x.as_u64()).unwrap_or(900),
            interval_secs: v.get("interval").and_then(|x| x.as_u64()).unwrap_or(5),
        };
        return json_response(200, serde_json::to_value(start).unwrap_or_default());
    }

    if method == Method::Post && url == "/v1/auth/github/poll" {
        let Ok(client_id) = std::env::var("GITHUB_CLIENT_ID") else {
            return json_response(
                503,
                serde_json::json!({ "error": "GITHUB_CLIENT_ID not configured on meigit-server" }),
            );
        };
        let Ok(body) = read_json(req) else {
            return json_response(400, serde_json::json!({ "error": "invalid_json" }));
        };
        let Some(device_code) = body.get("device_code").and_then(|v| v.as_str()) else {
            return json_response(400, serde_json::json!({ "error": "missing_device_code" }));
        };
        let token_resp = ureq::post("https://github.com/login/oauth/access_token")
            .set("Accept", "application/json")
            .send_form(&[
                ("client_id", client_id.as_str()),
                ("device_code", device_code),
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ]);
        let Ok(ok_tok) = token_resp else {
            return json_response(502, serde_json::json!({ "error": "github_poll_failed" }));
        };
        let Ok(tv) = ok_tok.into_json::<serde_json::Value>() else {
            return json_response(502, serde_json::json!({ "error": "github_bad_response" }));
        };
        if let Some(err) = tv.get("error").and_then(|e| e.as_str()) {
            let poll = match err {
                "authorization_pending" => DeviceFlowPoll::Pending,
                "slow_down" => DeviceFlowPoll::SlowDown,
                "expired_token" => DeviceFlowPoll::Expired,
                _ => DeviceFlowPoll::Denied,
            };
            return json_response(200, serde_json::to_value(poll).unwrap_or_default());
        }
        let Some(gh_token) = tv.get("access_token").and_then(|t| t.as_str()) else {
            return json_response(200, serde_json::to_value(DeviceFlowPoll::Pending).unwrap_or_default());
        };
        let user_json = ureq::get("https://api.github.com/user")
            .set("Authorization", &format!("Bearer {gh_token}"))
            .set("User-Agent", "meigit-server/0.1")
            .set("Accept", "application/vnd.github+json")
            .call()
            .ok()
            .and_then(|r| r.into_json::<serde_json::Value>().ok());
        let Some(uv) = user_json else {
            return json_response(502, serde_json::json!({ "error": "github_user_fetch_failed" }));
        };
        let login = uv.get("login").and_then(|v| v.as_str()).unwrap_or("user").to_string();
        let display_name = uv
            .get("name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&login)
            .to_string();
        let gh_user = GitHubUser {
            id: uv.get("id").and_then(|v| v.as_u64()).unwrap_or(0),
            login: login.clone(),
            display_name: display_name.clone(),
            avatar_url: uv.get("avatar_url").and_then(|v| v.as_str()).map(str::to_string),
        };

        // Fetch user's owned & collaborator repos so Home shows them immediately.
        let repos_json = ureq::get("https://api.github.com/user/repos?affiliation=owner,collaborator,organization_member&per_page=50&sort=updated")
            .set("Authorization", &format!("Bearer {gh_token}"))
            .set("User-Agent", "meigit-server/0.1")
            .set("Accept", "application/vnd.github+json")
            .call()
            .ok()
            .and_then(|r| r.into_json::<Vec<serde_json::Value>>().ok())
            .unwrap_or_default();

        let mut summaries = Vec::new();
        for rv in repos_json {
            let full_name = rv.get("full_name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let name = rv.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let owner_login = rv.pointer("/owner/login").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let is_owner = owner_login.eq_ignore_ascii_case(&login);
            let is_collab = !is_owner;
            let my_role = if is_owner { Role::Owner } else { Role::Collaborator };
            let mut members = Vec::new();
            if is_collab {
                // Fetch collaborator roster only for collab projects (best-effort).
                if let Ok(resp) = ureq::get(&format!("https://api.github.com/repos/{full_name}/collaborators?per_page=30"))
                    .set("Authorization", &format!("Bearer {gh_token}"))
                    .set("User-Agent", "meigit-server/0.1")
                    .set("Accept", "application/vnd.github+json")
                    .call()
                {
                    if let Ok(collabs) = resp.into_json::<Vec<serde_json::Value>>() {
                        for c in collabs {
                            let c_login = c.get("login").and_then(|v| v.as_str()).unwrap_or("").to_string();
                            let c_role = if c_login.eq_ignore_ascii_case(&owner_login) {
                                Role::Owner
                            } else {
                                Role::Collaborator
                            };
                            members.push(RepoMember {
                                display_name: c_login.clone(),
                                login: c_login,
                                role: c_role,
                            });
                        }
                    }
                }
            }
            summaries.push(ProjectSummary {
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

        let Ok(mut state) = ctx.state.lock() else {
            return json_response(500, serde_json::json!({ "error": "lock_failed" }));
        };
        let member_id = state
            .github_logins
            .get(&login)
            .cloned()
            .unwrap_or_else(|| format!("gh-{login}"));
        let owner_env = std::env::var("MEIGIT_OWNER_GITHUB_LOGIN").unwrap_or_default();
        let role = if !owner_env.is_empty() && owner_env.eq_ignore_ascii_case(&login) {
            Role::Owner
        } else {
            state
                .members
                .get(&member_id)
                .map(|m| m.role)
                .unwrap_or(Role::Collaborator)
        };
        let member = MemberInfo {
            member_id: member_id.clone(),
            display_name,
            role,
            path_scopes: Vec::new(),
            requires_approval: false,
            last_seen_utc: Some(Utc::now().to_rfc3339()),
            unposted_changes: 0,
            updates_behind: 0,
            revoked: false,
        };
        let raw_token = generate_token();
        state.tokens.push(TokenRecord {
            token_hash: sha256_hex(&raw_token),
            member_id: member_id.clone(),
        });
        state.github_logins.insert(login.clone(), member_id.clone());
        state.members.insert(member_id.clone(), member);
        state.projects.insert(member_id, summaries);
        let server_pubkey_b64 = AppContext::signing_key(&state)
            .map(|k| B64.encode(k.verifying_key().to_bytes()))
            .unwrap_or_default();
        let _ = ctx.save(&state);

        return json_response(
            200,
            serde_json::to_value(DeviceFlowPoll::Authorized {
                user: gh_user,
                device_token: raw_token,
                role,
                server_pubkey_b64,
            })
            .unwrap_or_default(),
        );
    }

    if method == Method::Post && url == "/v1/invites/redeem" {
        let Ok(body) = read_json(req) else {
            return json_response(400, serde_json::json!({ "error": "invalid_json" }));
        };
        let Some(nonce) = body.get("nonce_hex").and_then(|v| v.as_str()) else {
            return json_response(400, serde_json::json!({ "error": "missing_nonce" }));
        };
        let nonce_hash = hash_invite_secret(nonce);

        let Ok(mut state) = ctx.state.lock() else {
            return json_response(500, serde_json::json!({ "error": "lock_failed" }));
        };
        let now = Utc::now();
        let Some(inv) = state
            .invites
            .iter_mut()
            .find(|i| i.secret_hash == nonce_hash && !i.used && !i.revoked)
        else {
            return json_response(403, serde_json::json!({ "error": "INVITE_INVALID_OR_EXPIRED" }));
        };
        let expired = chrono::DateTime::parse_from_rfc3339(&inv.expires_at_utc)
            .map(|dt| now > dt.with_timezone(&Utc))
            .unwrap_or(true);
        if expired {
            return json_response(403, serde_json::json!({ "error": "INVITE_INVALID_OR_EXPIRED" }));
        }

        inv.used = true;
        let member_id = Uuid::new_v4().to_string();
        let member = MemberInfo {
            member_id: member_id.clone(),
            display_name: inv.display_name.clone(),
            role: inv.role,
            path_scopes: inv.path_scopes.clone(),
            requires_approval: inv.requires_approval,
            last_seen_utc: Some(now.to_rfc3339()),
            unposted_changes: 0,
            updates_behind: 0,
            revoked: false,
        };
        let raw_token = generate_token();
        state.tokens.push(TokenRecord {
            token_hash: sha256_hex(&raw_token),
            member_id: member_id.clone(),
        });
        state.members.insert(member_id, member.clone());
        let server_pubkey_b64 = AppContext::signing_key(&state)
            .map(|k| B64.encode(k.verifying_key().to_bytes()))
            .unwrap_or_default();
        let _ = ctx.save(&state);

        return json_response(
            200,
            serde_json::json!({
                "project_id": state.project_id,
                "project_name": state.project_name,
                "git_remote_url": state.git_remote_url,
                "member": member,
                "device_token": raw_token,
                "server_pubkey_b64": server_pubkey_b64,
                "owner_pubkey_b64": state.owner_pubkey_b64,
                "frozen": state.frozen,
                "rules_version": state.rules_version,
            }),
        );
    }

    let Ok(mut state) = ctx.state.lock() else {
        return json_response(500, serde_json::json!({ "error": "lock_failed" }));
    };

    if method == Method::Post && url == "/v1/actions/allocate" {
        if !ctx.is_hook_authorized(req, &state) {
            return json_response(401, serde_json::json!({ "error": "unauthorized_hook" }));
        }
        let Ok(body) = read_json(req) else {
            return json_response(400, serde_json::json!({ "error": "invalid_json" }));
        };
        let seq = state.next_seq;
        state.next_seq += 1;
        let action_id = format_action_id(seq);
        let mut entry = ActivityEntry {
            schema_version: ACTIVITY_SCHEMA_VERSION,
            seq,
            action_id: action_id.clone(),
            action_kind: ActionKind::PostModel,
            author: body.get("author").and_then(|v| v.as_str()).unwrap_or("unknown").into(),
            utc_timestamp: Utc::now().to_rfc3339(),
            summary: body.get("summary").and_then(|v| v.as_str()).unwrap_or("Updated project").into(),
            comment: body.get("comment").and_then(|v| v.as_str()).unwrap_or("").into(),
            models: serde_json::from_value(body.get("models").cloned().unwrap_or_default()).unwrap_or_default(),
            affected_paths: serde_json::from_value(body.get("affected_paths").cloned().unwrap_or_default()).unwrap_or_default(),
            commit_oid: body.get("commit_oid").and_then(|v| v.as_str()).unwrap_or("").into(),
            approval_status: ApprovalStatus::Direct,
            backup_filename: body.get("backup_filename").and_then(|v| v.as_str()).map(str::to_string),
            reverted_action_id: None,
            prev_hash: state.last_entry_hash.clone(),
            entry_hash: String::new(),
            server_sig_b64: None,
        };
        if let Ok(key) = AppContext::signing_key(&state) {
            entry.seal_and_sign(Some(&key));
        }
        state.last_entry_hash = entry.entry_hash.clone();
        state.activity.push(entry.clone());
        let _ = ctx.save(&state);
        return json_response(200, serde_json::to_value(entry).unwrap_or_default());
    }

    let Some(caller) = ctx.auth_member(req, &state).cloned() else {
        return json_response(401, serde_json::json!({ "error": "unauthorized" }));
    };

    match (method, url.as_str()) {
        (Method::Get, "/v1/projects") => {
            let list = state
                .projects
                .get(&caller.member_id)
                .cloned()
                .unwrap_or_default();
            json_response(200, serde_json::to_value(list).unwrap_or_default())
        }
        (Method::Get, "/v1/state") => {
            let now = Utc::now();
            state.claims.retain(|c| {
                chrono::DateTime::parse_from_rfc3339(&c.expires_at_utc)
                    .map(|dt| dt.with_timezone(&Utc) > now)
                    .unwrap_or(false)
            });
            let members: Vec<MemberInfo> = state.members.values().cloned().collect();
            json_response(
                200,
                serde_json::json!({
                    "project_id": state.project_id,
                    "project_name": state.project_name,
                    "frozen": state.frozen,
                    "rules_version": state.rules_version,
                    "claims": state.claims,
                    "members": members,
                    "save_points": state.save_points,
                    "approvals": state.approvals,
                }),
            )
        }
        (Method::Get, "/v1/activity") => {
            json_response(200, serde_json::to_value(&state.activity).unwrap_or_default())
        }
        (Method::Post, "/v1/freeze") => {
            if caller.role != Role::Owner {
                return json_response(403, serde_json::json!({ "error": "owner_only" }));
            }
            let Ok(body) = read_json(req) else {
                return json_response(400, serde_json::json!({ "error": "invalid_json" }));
            };
            state.frozen = body.get("frozen").and_then(|v| v.as_bool()).unwrap_or(false);
            let _ = ctx.save(&state);
            json_response(200, serde_json::json!({ "frozen": state.frozen }))
        }
        (Method::Post, "/v1/invites") => {
            if caller.role != Role::Owner {
                return json_response(403, serde_json::json!({ "error": "owner_only" }));
            }
            let Ok(body) = read_json(req) else {
                return json_response(400, serde_json::json!({ "error": "invalid_json" }));
            };
            let display_name = body
                .get("display_name")
                .and_then(|v| v.as_str())
                .unwrap_or("Collaborator")
                .to_string();
            let role = match body.get("role").and_then(|v| v.as_str()) {
                Some("owner") => Role::Owner,
                _ => Role::Collaborator,
            };
            let path_scopes: Vec<String> = body
                .get("path_scopes")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            let requires_approval = body
                .get("requires_approval")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let ttl_hours = body.get("ttl_hours").and_then(|v| v.as_i64()).unwrap_or(24);
            let secret = generate_invite_secret_hex();
            let id = Uuid::new_v4().to_string();
            state.invites.push(InviteRecord {
                id: id.clone(),
                secret_hash: hash_invite_secret(&secret),
                display_name,
                role,
                path_scopes,
                requires_approval,
                expires_at_utc: (Utc::now() + Duration::hours(ttl_hours.clamp(1, 168))).to_rfc3339(),
                used: false,
                revoked: false,
            });
            let _ = ctx.save(&state);
            let invite_key = encode_invite_key(&InvitePayload {
                server_url: ctx.server_url.clone(),
                project_id: state.project_id.clone(),
                nonce_hex: secret,
            });
            json_response(201, serde_json::json!({ "id": id, "invite_key": invite_key }))
        }
        (Method::Post, "/v1/members/revoke") => {
            if caller.role != Role::Owner {
                return json_response(403, serde_json::json!({ "error": "owner_only" }));
            }
            let Ok(body) = read_json(req) else {
                return json_response(400, serde_json::json!({ "error": "invalid_json" }));
            };
            let Some(member_id) = body.get("member_id").and_then(|v| v.as_str()) else {
                return json_response(400, serde_json::json!({ "error": "missing_member_id" }));
            };
            if let Some(m) = state.members.get_mut(member_id) {
                m.revoked = true;
            }
            state.tokens.retain(|t| t.member_id != member_id);
            let _ = ctx.save(&state);
            json_response(200, serde_json::json!({ "revoked": member_id }))
        }
        (Method::Post, "/v1/claims") => {
            let Ok(body) = read_json(req) else {
                return json_response(400, serde_json::json!({ "error": "invalid_json" }));
            };
            let Some(model_name) = body.get("model_name").and_then(|v| v.as_str()) else {
                return json_response(400, serde_json::json!({ "error": "missing_model_name" }));
            };
            let note = body.get("note").and_then(|v| v.as_str()).unwrap_or("").to_string();
            state
                .claims
                .retain(|c| !(c.model_name.eq_ignore_ascii_case(model_name) && c.member_name == caller.display_name));
            let claim = SoftClaim {
                model_name: model_name.to_string(),
                member_name: caller.display_name.clone(),
                note,
                expires_at_utc: (Utc::now() + Duration::hours(4)).to_rfc3339(),
            };
            state.claims.push(claim.clone());
            let _ = ctx.save(&state);
            json_response(200, serde_json::to_value(claim).unwrap_or_default())
        }
        (Method::Post, "/v1/heartbeat") => {
            let Ok(body) = read_json(req) else {
                return json_response(400, serde_json::json!({ "error": "invalid_json" }));
            };
            if let Some(m) = state.members.get_mut(&caller.member_id) {
                m.last_seen_utc = Some(Utc::now().to_rfc3339());
                m.unposted_changes = body.get("unposted_changes").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                m.updates_behind = body.get("updates_behind").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
            }
            let _ = ctx.save(&state);
            json_response(200, serde_json::json!({ "ok": true }))
        }
        (Method::Post, "/v1/savepoints") => {
            if caller.role != Role::Owner {
                return json_response(403, serde_json::json!({ "error": "owner_only" }));
            }
            let Ok(body) = read_json(req) else {
                return json_response(400, serde_json::json!({ "error": "invalid_json" }));
            };
            let sp = SavePoint {
                id: format!("SP-{}", state.save_points.len() + 1),
                name: body.get("name").and_then(|v| v.as_str()).unwrap_or("Milestone").into(),
                commit_oid: body.get("commit_oid").and_then(|v| v.as_str()).unwrap_or("").into(),
                created_by: caller.display_name,
                created_at_utc: Utc::now().to_rfc3339(),
                note: body.get("note").and_then(|v| v.as_str()).unwrap_or("").into(),
            };
            state.save_points.push(sp.clone());
            let _ = ctx.save(&state);
            json_response(201, serde_json::to_value(sp).unwrap_or_default())
        }
        _ => json_response(404, serde_json::json!({ "error": "not_found" })),
    }
}

fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    let bind = std::env::var("MEIGIT_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8787".into());
    let state_path = PathBuf::from(
        std::env::var("MEIGIT_STATE_PATH").unwrap_or_else(|_| "./meigit-server-state.json".into()),
    );
    let server_url = std::env::var("MEIGIT_PUBLIC_URL")
        .unwrap_or_else(|_| format!("http://{bind}"));

    let (state, _bootstrap_key) = load_or_init_state(&state_path)?;
    let ctx = Arc::new(AppContext {
        state_path,
        state: Mutex::new(state),
        server_url,
    });

    let server = Server::http(&bind).map_err(|e| anyhow::anyhow!("bind {bind}: {e}"))?;
    tracing::info!(%bind, "meigit-server listening");

    for mut req in server.incoming_requests() {
        let resp = handle_request(&ctx, &mut req);
        let _ = req.respond(resp).context("send response");
    }
    Ok(())
}
