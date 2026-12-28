use anyhow::{bail, Context, Result};
use meigit_domain::models::Role;
use meigit_domain::path::{detect_path_collisions, validate_repo_path};
use meigit_domain::rules::{CompiledRules, PathDecision, SyncRulesFile, RULES_FILE_NAME};
use std::io::{self, Read};
use std::process::Command;

const ZERO_OID: &str = "0000000000000000000000000000000000000000";

/// Server-side Git `pre-receive` hook enforcing the exact same `meigit-domain` rules
/// even when a collaborator bypasses the desktop app using plain `git`.
///
/// Expected env vars (set by Forgejo/Gitea/sidecar wrapper):
/// - `MEIGIT_PUSHER_NAME`      (authenticated member display name)
/// - `MEIGIT_PUSHER_ROLE`      (`owner` or `collaborator`, default `collaborator`)
/// - `MEIGIT_OWNER_PUBKEY_B64` (pinned Owner Ed25519 verifying key)
/// - `MEIGIT_KEY_EPOCH`        (expected key epoch, default `1`)
/// - `MEIGIT_FROZEN`           (`true` / `1` blocks collaborator pushes)
/// - `MEIGIT_PROTECTED_BRANCH` (default `refs/heads/main`)
fn main() -> Result<()> {
    let mut stdin_buf = String::new();
    io::stdin().read_to_string(&mut stdin_buf)?;

    let pusher = std::env::var("MEIGIT_PUSHER_NAME").unwrap_or_else(|_| "unknown".into());
    let role = match std::env::var("MEIGIT_PUSHER_ROLE")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "owner" => Role::Owner,
        _ => Role::Collaborator,
    };
    let frozen = matches!(
        std::env::var("MEIGIT_FROZEN").unwrap_or_default().as_str(),
        "1" | "true" | "TRUE"
    );
    let protected_branch =
        std::env::var("MEIGIT_PROTECTED_BRANCH").unwrap_or_else(|_| "refs/heads/main".into());
    let owner_pubkey = std::env::var("MEIGIT_OWNER_PUBKEY_B64").ok();
    let expected_epoch: u64 = std::env::var("MEIGIT_KEY_EPOCH")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);

    for line in stdin_buf.lines() {
        let mut parts = line.split_whitespace();
        let (Some(old_oid), Some(new_oid), Some(ref_name)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };

        validate_ref_update(
            old_oid,
            new_oid,
            ref_name,
            &protected_branch,
            &pusher,
            role,
            frozen,
            owner_pubkey.as_deref(),
            expected_epoch,
        )?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_ref_update(
    old_oid: &str,
    new_oid: &str,
    ref_name: &str,
    protected_branch: &str,
    pusher: &str,
    role: Role,
    frozen: bool,
    owner_pubkey_b64: Option<&str>,
    expected_epoch: u64,
) -> Result<()> {
    // 1. Block branch deletion on protected branch.
    if ref_name == protected_branch && new_oid == ZERO_OID {
        bail!("REJECTED: deleting {protected_branch} is prohibited.");
    }

    // 2. Block force-push / non-fast-forward on protected branch.
    if ref_name == protected_branch && old_oid != ZERO_OID {
        let is_ff = Command::new("git")
            .args(["merge-base", "--is-ancestor", old_oid, new_oid])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !is_ff {
            bail!("REJECTED: force-push / non-fast-forward update is prohibited on {protected_branch}.");
        }
    }

    // 3. Enforce Freeze for Collaborators.
    if frozen && role != Role::Owner && ref_name == protected_branch {
        bail!("REJECTED: project is currently frozen by the Owner.");
    }

    // 4. Load & verify `.syncrules.json` from old_oid (baseline) and new_oid (anti-tamper/rollback).
    let old_rules = if old_oid != ZERO_OID {
        read_rules_at(old_oid).ok()
    } else {
        None
    };
    let min_version = old_rules.as_ref().map(|r| r.rules_version).unwrap_or(1);

    let active_rules = if let Ok(new_rules) = read_rules_at(new_oid) {
        if let Some(pk) = owner_pubkey_b64 {
            new_rules
                .verify(pk, expected_epoch, min_version)
                .context("REJECTED: .syncrules.json failed signature or anti-rollback check")?;
        }
        old_rules.unwrap_or(new_rules)
    } else if let Some(existing) = old_rules {
        if role != Role::Owner {
            bail!("REJECTED: collaborators cannot delete {RULES_FILE_NAME}.");
        }
        existing
    } else {
        SyncRulesFile::new_default("default", "Project", "Owner", "1970-01-01T00:00:00Z")
    };

    let compiled = CompiledRules::compile(active_rules)?;

    // 5. Inspect full tree at `new_oid` for symlinks and cross-OS path collisions.
    let tree_entries = list_tree_entries(new_oid)?;
    let mut all_paths = Vec::with_capacity(tree_entries.len());
    for (mode, path) in &tree_entries {
        if mode == "120000" {
            bail!("REJECTED: symlink '{path}' is prohibited by cross-OS policy.");
        }
        validate_repo_path(path).with_context(|| format!("REJECTED: unsafe path '{path}'"))?;
        all_paths.push(path.clone());
    }
    let collisions = detect_path_collisions(&all_paths);
    if let Some(col) = collisions.first() {
        bail!(
            "REJECTED: cross-OS filename collision ({:?}): {:?}",
            col.kind,
            col.paths
        );
    }

    // 6. Enforce locked paths & member scopes for Collaborators on every changed file.
    if role != Role::Owner && ref_name == protected_branch {
        let changed = diff_changed_paths(old_oid, new_oid)?;
        for path in changed {
            match compiled.evaluate(&path, pusher, role) {
                PathDecision::Allowed { .. } => {}
                PathDecision::BlockedLocked { matched_pattern } => {
                    bail!("REJECTED: '{path}' violates locked path rule '{matched_pattern}'.");
                }
                PathDecision::BlockedOutsideAllowed => {
                    bail!("REJECTED: '{path}' is outside Allowed project folders.");
                }
                PathDecision::BlockedOutsideMemberScope => {
                    bail!("REJECTED: '{path}' is outside member '{pusher}' scope.");
                }
                PathDecision::BlockedInvalidPath(err) => {
                    bail!("REJECTED: '{path}' invalid: {err}");
                }
            }
        }
    }

    Ok(())
}

fn read_rules_at(oid: &str) -> Result<SyncRulesFile> {
    let spec = format!("{oid}:{RULES_FILE_NAME}");
    let out = Command::new("git").args(["show", &spec]).output()?;
    if !out.status.success() {
        bail!("rules file not present at {oid}");
    }
    let val: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    Ok(SyncRulesFile::migrate(val)?)
}

fn list_tree_entries(oid: &str) -> Result<Vec<(String, String)>> {
    let out = Command::new("git")
        .args(["ls-tree", "-r", "-z", oid])
        .output()?;
    if !out.status.success() {
        bail!("git ls-tree failed");
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut entries = Vec::new();
    for rec in text.split('\0') {
        if rec.is_empty() {
            continue;
        }
        if let Some((meta, path)) = rec.split_once('\t') {
            let mode = meta.split_whitespace().next().unwrap_or("").to_string();
            entries.push((mode, path.to_string()));
        }
    }
    Ok(entries)
}

fn diff_changed_paths(old_oid: &str, new_oid: &str) -> Result<Vec<String>> {
    let out = if old_oid == ZERO_OID {
        Command::new("git")
            .args(["diff-tree", "--no-commit-id", "--no-renames", "--name-only", "-r", new_oid])
            .output()?
    } else {
        Command::new("git")
            .args(["diff", "--no-renames", "--name-only", "-z", old_oid, new_oid])
            .output()?
    };
    let text = String::from_utf8_lossy(&out.stdout);
    if old_oid == ZERO_OID {
        Ok(text
            .lines()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect())
    } else {
        Ok(text
            .split('\0')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect())
    }
}
