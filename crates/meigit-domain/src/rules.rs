use crate::models::Role;
use crate::path::{canonical_fold_key, validate_repo_path, PathError};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

pub const RULES_SCHEMA_VERSION: u32 = 1;
pub const RULES_FILE_NAME: &str = ".syncrules.json";

#[derive(Debug, Error)]
pub enum RulesError {
    #[error("invalid rules schema version {found}, expected <= {supported}")]
    UnsupportedSchema { found: u32, supported: u32 },
    #[error("invalid glob pattern '{pattern}': {source}")]
    InvalidGlob {
        pattern: String,
        source: globset::Error,
    },
    #[error("rules file signature is missing")]
    MissingSignature,
    #[error("rules file signature is invalid")]
    InvalidSignature,
    #[error("rules version downgrade detected: current {current}, incoming {incoming}")]
    VersionDowngrade { current: u64, incoming: u64 },
    #[error("rules key epoch mismatch: expected {expected}, found {found}")]
    KeyEpochMismatch { expected: u64, found: u64 },
    #[error("invalid public key encoding")]
    InvalidPublicKey,
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("path error: {0}")]
    Path(#[from] PathError),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncRulesFile {
    pub schema_version: u32,
    pub project_id: String,
    pub project_name: String,
    /// Strictly monotonic counter — prevents replay/downgrade of older signed rules.
    pub rules_version: u64,
    /// Incremented only on Owner key rotation signed by the offline Recovery Key.
    pub key_epoch: u64,
    pub updated_at_utc: String,
    pub updated_by: String,
    /// Paths nobody except Owner may edit, rename, move, or delete.
    pub locked_paths: Vec<String>,
    /// Allowed workspace roots where Collaborators may post.
    pub allowed_paths: Vec<String>,
    /// Optional explicit globs mapped to named "Models" for grouping.
    #[serde(default)]
    pub model_groups: BTreeMap<String, Vec<String>>,
    /// Per-member restricted path scopes (in addition to role + allowed_paths).
    #[serde(default)]
    pub member_scopes: BTreeMap<String, Vec<String>>,
    /// Members requiring Owner approval before changes land on main.
    #[serde(default)]
    pub approval_required_members: Vec<String>,
    /// Natural-language advisory rules evaluated by AI (never authoritative alone).
    #[serde(default)]
    pub advisory_rules: Vec<String>,
    /// Paths excluded from ever being sent to cloud AI review.
    #[serde(default = "default_ai_excluded")]
    pub ai_excluded_paths: Vec<String>,
    /// Whether cloud AI review is explicitly enabled by the Owner (defaults to false).
    #[serde(default)]
    pub cloud_ai_enabled: bool,
    /// File extensions/globs that should be tracked via Git LFS.
    #[serde(default = "default_lfs_patterns")]
    pub lfs_patterns: Vec<String>,
    /// Symlink handling policy ("block" enforced in v1).
    #[serde(default = "default_symlink_policy")]
    pub symlink_policy: String,
    /// Whether posting is paused across the team (project freeze).
    #[serde(default)]
    pub frozen: bool,
    /// Base64 Ed25519 signature over canonical JSON bytes of all fields except `signature_b64`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_b64: Option<String>,
}

fn default_ai_excluded() -> Vec<String> {
    vec![
        "**/.env".into(),
        "**/.env.*".into(),
        "**/*.pem".into(),
        "**/*.key".into(),
        "**/secrets/**".into(),
    ]
}

fn default_lfs_patterns() -> Vec<String> {
    vec![
        "**/*.png".into(),
        "**/*.psd".into(),
        "**/*.blend".into(),
        "**/*.fbx".into(),
        "**/*.wav".into(),
        "**/*.uasset".into(),
        "**/*.zip".into(),
    ]
}

fn default_symlink_policy() -> String {
    "block".into()
}

impl SyncRulesFile {
    pub fn new_default(project_id: impl Into<String>, project_name: impl Into<String>, owner: impl Into<String>, now_utc: impl Into<String>) -> Self {
        Self {
            schema_version: RULES_SCHEMA_VERSION,
            project_id: project_id.into(),
            project_name: project_name.into(),
            rules_version: 1,
            key_epoch: 1,
            updated_at_utc: now_utc.into(),
            updated_by: owner.into(),
            locked_paths: vec![
                "Visual/**".into(),
                "Hub/**".into(),
                "HubEditor/**".into(),
                "Design/**".into(),
                ".syncrules.json".into(),
                "activity.jsonl".into(),
            ],
            allowed_paths: vec![
                "Models/**".into(),
                "Core/**".into(),
                "Logic/**".into(),
            ],
            model_groups: BTreeMap::new(),
            member_scopes: BTreeMap::new(),
            approval_required_members: Vec::new(),
            advisory_rules: vec![
                "Do not alter public interfaces referenced by Hub or Visual without notifying the Owner.".into(),
            ],
            ai_excluded_paths: default_ai_excluded(),
            cloud_ai_enabled: false,
            lfs_patterns: default_lfs_patterns(),
            symlink_policy: default_symlink_policy(),
            frozen: false,
            signature_b64: None,
        }
    }

    /// Open-by-default rules for arbitrary repositories (allows `**`, locks only
    /// what the Owner explicitly selects in the file/folder tree).
    pub fn new_open_project(
        project_id: impl Into<String>,
        project_name: impl Into<String>,
        owner: impl Into<String>,
        now_utc: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: RULES_SCHEMA_VERSION,
            project_id: project_id.into(),
            project_name: project_name.into(),
            rules_version: 1,
            key_epoch: 1,
            updated_at_utc: now_utc.into(),
            updated_by: owner.into(),
            locked_paths: vec![".syncrules.json".into(), "activity.jsonl".into()],
            allowed_paths: vec!["**".into()],
            model_groups: BTreeMap::new(),
            member_scopes: BTreeMap::new(),
            approval_required_members: Vec::new(),
            advisory_rules: Vec::new(),
            ai_excluded_paths: default_ai_excluded(),
            cloud_ai_enabled: false,
            lfs_patterns: default_lfs_patterns(),
            symlink_policy: default_symlink_policy(),
            frozen: false,
            signature_b64: None,
        }
    }

    /// Canonical bytes to sign/verify (deterministic JSON without `signature_b64`).
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, RulesError> {
        let mut unsigned = self.clone();
        unsigned.signature_b64 = None;
        let value = serde_json::to_value(&unsigned)?;
        let sorted = sort_json_value(value);
        Ok(serde_json::to_vec(&sorted)?)
    }

    pub fn sign(&mut self, signing_key: &SigningKey) -> Result<(), RulesError> {
        let bytes = self.canonical_signing_bytes()?;
        let sig = signing_key.sign(&bytes);
        self.signature_b64 = Some(B64.encode(sig.to_bytes()));
        Ok(())
    }

    pub fn verify(
        &self,
        owner_pubkey_b64: &str,
        expected_key_epoch: u64,
        min_version: u64,
    ) -> Result<(), RulesError> {
        if self.schema_version > RULES_SCHEMA_VERSION {
            return Err(RulesError::UnsupportedSchema {
                found: self.schema_version,
                supported: RULES_SCHEMA_VERSION,
            });
        }
        if self.key_epoch != expected_key_epoch {
            return Err(RulesError::KeyEpochMismatch {
                expected: expected_key_epoch,
                found: self.key_epoch,
            });
        }
        if self.rules_version < min_version {
            return Err(RulesError::VersionDowngrade {
                current: min_version,
                incoming: self.rules_version,
            });
        }
        let sig_b64 = self
            .signature_b64
            .as_deref()
            .ok_or(RulesError::MissingSignature)?;
        let sig_bytes = B64
            .decode(sig_b64)
            .map_err(|_| RulesError::InvalidSignature)?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| RulesError::InvalidSignature)?;
        let sig = Signature::from_bytes(&sig_arr);

        let pk_bytes = B64
            .decode(owner_pubkey_b64)
            .map_err(|_| RulesError::InvalidPublicKey)?;
        let pk_arr: [u8; 32] = pk_bytes
            .try_into()
            .map_err(|_| RulesError::InvalidPublicKey)?;
        let verifying_key =
            VerifyingKey::from_bytes(&pk_arr).map_err(|_| RulesError::InvalidPublicKey)?;

        let canonical = self.canonical_signing_bytes()?;
        verifying_key
            .verify(&canonical, &sig)
            .map_err(|_| RulesError::InvalidSignature)
    }

    /// Migrate older schema versions forward in place.
    pub fn migrate(mut value: serde_json::Value) -> Result<Self, RulesError> {
        let ver = value
            .get("schema_version")
            .and_then(|v| v.as_u64())
            .unwrap_or(1) as u32;
        if ver > RULES_SCHEMA_VERSION {
            return Err(RulesError::UnsupportedSchema {
                found: ver,
                supported: RULES_SCHEMA_VERSION,
            });
        }
        if value.get("symlink_policy").is_none() {
            value["symlink_policy"] = serde_json::Value::String("block".into());
        }
        let parsed: Self = serde_json::from_value(value)?;
        Ok(parsed)
    }
}

fn sort_json_value(val: serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Object(map) => {
            let mut btree = BTreeMap::new();
            for (k, v) in map {
                btree.insert(k, sort_json_value(v));
            }
            let out: serde_json::Map<String, serde_json::Value> = btree.into_iter().collect();
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.into_iter().map(sort_json_value).collect())
        }
        other => other,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathDecision {
    Allowed { model_name: String },
    BlockedLocked { matched_pattern: String },
    BlockedOutsideAllowed,
    BlockedOutsideMemberScope,
    BlockedInvalidPath(PathError),
}

#[derive(Debug, Clone)]
pub struct CompiledRules {
    pub rules: SyncRulesFile,
    locked_set: GlobSet,
    locked_patterns: Vec<String>,
    allowed_set: GlobSet,
    ai_excluded_set: GlobSet,
    member_scopes: BTreeMap<String, GlobSet>,
    model_groups: Vec<(String, GlobSet)>,
}

fn compile_patterns(patterns: &[String]) -> Result<GlobSet, RulesError> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        let canonical = canonical_fold_key(pat);
        let glob = GlobBuilder::new(&canonical)
            .literal_separator(true)
            .build()
            .map_err(|source| RulesError::InvalidGlob {
                pattern: pat.clone(),
                source,
            })?;
        builder.add(glob);
    }
    builder.build().map_err(|source| RulesError::InvalidGlob {
        pattern: patterns.join(","),
        source,
    })
}

impl CompiledRules {
    pub fn compile(rules: SyncRulesFile) -> Result<Self, RulesError> {
        let locked_set = compile_patterns(&rules.locked_paths)?;
        let allowed_set = compile_patterns(&rules.allowed_paths)?;
        let ai_excluded_set = compile_patterns(&rules.ai_excluded_paths)?;

        let mut member_scopes = BTreeMap::new();
        for (member, pats) in &rules.member_scopes {
            member_scopes.insert(member.to_lowercase(), compile_patterns(pats)?);
        }

        let mut model_groups = Vec::new();
        for (name, pats) in &rules.model_groups {
            model_groups.push((name.clone(), compile_patterns(pats)?));
        }

        Ok(Self {
            locked_patterns: rules.locked_paths.clone(),
            locked_set,
            allowed_set,
            ai_excluded_set,
            member_scopes,
            model_groups,
            rules,
        })
    }

    /// Evaluate a single repository-relative path for a member and role.
    /// Identical behavior on Windows and Linux via NFC + POSIX `/` + lowercase fold.
    pub fn evaluate(&self, raw_path: &str, member: &str, role: Role) -> PathDecision {
        let normalized = match validate_repo_path(raw_path) {
            Ok(p) => p,
            Err(e) => return PathDecision::BlockedInvalidPath(e),
        };
        let key = canonical_fold_key(&normalized);

        if role == Role::Owner || crate::github::is_super_owner_login(member) {
            return PathDecision::Allowed {
                model_name: self.model_name_for(&normalized, &key),
            };
        }

        // Protected rules & activity log are always locked for Collaborators.
        if key == RULES_FILE_NAME || key == "activity.jsonl" {
            return PathDecision::BlockedLocked {
                matched_pattern: normalized,
            };
        }

        let locked_matches = self.locked_set.matches(&key);
        if let Some(&idx) = locked_matches.first() {
            let pat = self
                .locked_patterns
                .get(idx)
                .cloned()
                .unwrap_or_else(|| "locked".into());
            return PathDecision::BlockedLocked {
                matched_pattern: pat,
            };
        }

        if !self.allowed_set.is_match(&key) {
            return PathDecision::BlockedOutsideAllowed;
        }

        if let Some(scope) = self.member_scopes.get(&member.to_lowercase()) {
            if !scope.is_match(&key) {
                return PathDecision::BlockedOutsideMemberScope;
            }
        }

        PathDecision::Allowed {
            model_name: self.model_name_for(&normalized, &key),
        }
    }

    /// Evaluate a rename/move pair: BOTH source and destination must be permitted
    /// so a collaborator cannot smuggle a locked file out by renaming it.
    pub fn evaluate_rename(
        &self,
        from_path: &str,
        to_path: &str,
        member: &str,
        role: Role,
    ) -> PathDecision {
        let from_dec = self.evaluate(from_path, member, role);
        if !matches!(from_dec, PathDecision::Allowed { .. }) {
            return from_dec;
        }
        self.evaluate(to_path, member, role)
    }

    pub fn is_ai_excluded(&self, raw_path: &str) -> bool {
        let key = canonical_fold_key(raw_path);
        self.ai_excluded_set.is_match(&key)
    }

    /// Return the matching explicit lock pattern regardless of role (so Owners are also
    /// alerted when they accidentally edit a file/folder they explicitly locked).
    pub fn explicit_lock_match(&self, raw_path: &str) -> Option<String> {
        let norm = validate_repo_path(raw_path).ok()?;
        let key = canonical_fold_key(&norm);
        // Never lock `.syncrules.json` or `activity.jsonl` against Owner editing via the app.
        if key == RULES_FILE_NAME || key == "activity.jsonl" {
            return None;
        }
        let matches = self.locked_set.matches(&key);
        let idx = matches.first()?;
        self.locked_patterns.get(*idx).cloned()
    }

    /// Group a path into a human-friendly "Model" name using explicit `model_groups`
    /// first, otherwise the default rule: first subfolder under an Allowed root
    /// (e.g. `Models/Combat/sword.rs` -> `Combat`), or file stem if directly inside root.
    pub fn model_name_for(&self, normalized_path: &str, fold_key: &str) -> String {
        for (name, set) in &self.model_groups {
            if set.is_match(fold_key) {
                return name.clone();
            }
        }
        let segs: Vec<&str> = normalized_path.split('/').collect();
        if segs.len() >= 3 {
            segs[1].to_string()
        } else if segs.len() == 2 {
            let file = segs[1];
            file.split('.').next().unwrap_or(file).to_string()
        } else {
            let file = segs[0];
            file.split('.').next().unwrap_or(file).to_string()
        }
    }

    pub fn requires_approval(&self, member: &str) -> bool {
        if crate::github::is_super_owner_login(member) {
            return false;
        }
        self.rules
            .approval_required_members
            .iter()
            .any(|m| m.eq_ignore_ascii_case(member))
    }
}

/// Generate an Ed25519 Owner signing keypair as `(secret_b64, public_b64)`.
pub fn generate_owner_keypair_b64() -> (String, String) {
    let sk = SigningKey::generate(&mut rand_core::OsRng);
    let secret_b64 = B64.encode(sk.to_bytes());
    let pub_b64 = B64.encode(sk.verifying_key().to_bytes());
    (secret_b64, pub_b64)
}

/// Sign a `SyncRulesFile` using a Base64-encoded 32-byte Ed25519 secret seed.
pub fn sign_rules_with_secret_b64(
    rules: &mut SyncRulesFile,
    secret_b64: &str,
) -> Result<String, RulesError> {
    let raw = B64
        .decode(secret_b64.trim())
        .map_err(|_| RulesError::InvalidPublicKey)?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| RulesError::InvalidPublicKey)?;
    let sk = SigningKey::from_bytes(&bytes);
    rules.sign(&sk)?;
    Ok(B64.encode(sk.verifying_key().to_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use rand_core::OsRng;

    #[test]
    fn case_insensitive_lock_cannot_be_bypassed() {
        let mut rules = SyncRulesFile::new_default("p1", "Demo", "Owner", "2026-12-24T00:00:00Z");
        rules
            .member_scopes
            .insert("minh".into(), vec!["Models/Combat/**".into()]);
        let compiled = CompiledRules::compile(rules).expect("compile");

        assert!(matches!(
            compiled.evaluate("visual/logo.png", "minh", Role::Collaborator),
            PathDecision::BlockedLocked { .. }
        ));
        assert!(matches!(
            compiled.evaluate("VISUAL/nested/a.png", "minh", Role::Collaborator),
            PathDecision::BlockedLocked { .. }
        ));
        assert!(matches!(
            compiled.evaluate("Models/Combat/sword.rs", "minh", Role::Collaborator),
            PathDecision::Allowed { ref model_name } if model_name == "Combat"
        ));
        assert!(matches!(
            compiled.evaluate("Models/Inventory/bag.rs", "minh", Role::Collaborator),
            PathDecision::BlockedOutsideMemberScope
        ));
        // Rename from locked path to allowed path must be blocked.
        assert!(matches!(
            compiled.evaluate_rename("Visual/hud.png", "Models/Combat/hud.png", "minh", Role::Collaborator),
            PathDecision::BlockedLocked { .. }
        ));
        // Owner can touch locked paths.
        assert!(matches!(
            compiled.evaluate("Visual/hud.png", "Owner", Role::Owner),
            PathDecision::Allowed { .. }
        ));
    }

    #[test]
    fn ed25519_signature_and_anti_rollback() {
        let signing = SigningKey::generate(&mut OsRng);
        let pub_b64 = B64.encode(signing.verifying_key().to_bytes());
        let mut rules = SyncRulesFile::new_default("p1", "Demo", "Owner", "2026-12-24T00:00:00Z");
        rules.rules_version = 5;
        rules.sign(&signing).expect("sign");

        assert!(rules.verify(&pub_b64, 1, 5).is_ok());
        assert!(matches!(
            rules.verify(&pub_b64, 1, 6),
            Err(RulesError::VersionDowngrade { .. })
        ));
        assert!(matches!(
            rules.verify(&pub_b64, 2, 1),
            Err(RulesError::KeyEpochMismatch { .. })
        ));

        let mut tampered = rules.clone();
        tampered.locked_paths.clear();
        assert!(matches!(
            tampered.verify(&pub_b64, 1, 1),
            Err(RulesError::InvalidSignature)
        ));
    }

    proptest! {
        #[test]
        fn locked_visual_always_blocked_regardless_of_case(name in "[a-zA-Z0-9_-]{1,12}\\.[a-z]{1,4}") {
            let rules = SyncRulesFile::new_default("p1", "Demo", "Owner", "2026-12-24T00:00:00Z");
            let compiled = CompiledRules::compile(rules).unwrap();
            let lower = format!("visual/{name}");
            let upper = format!("VISUAL/{name}");
            let lower_ok = matches!(compiled.evaluate(&lower, "bob", Role::Collaborator), PathDecision::BlockedLocked { .. });
            let upper_ok = matches!(compiled.evaluate(&upper, "bob", Role::Collaborator), PathDecision::BlockedLocked { .. });
            prop_assert!(lower_ok);
            prop_assert!(upper_ok);
        }
    }
}
