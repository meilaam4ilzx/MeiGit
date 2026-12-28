use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorCatalogEntry {
    pub code: &'static str,
    pub plain_sentence: &'static str,
    pub fix_label: &'static str,
    pub fix_action_id: &'static str,
    pub auto_safe: bool,
}

/// Authoritative error catalog: internal code -> 1 plain sentence + 1-click fix.
pub const ERROR_CATALOG: &[ErrorCatalogEntry] = &[
    ErrorCatalogEntry {
        code: "LOCKED_PATH_VIOLATION",
        plain_sentence: "One or more edited files are in a protected folder.",
        fix_label: "Restore Protected Files",
        fix_action_id: "restore_protected",
        auto_safe: true,
    },
    ErrorCatalogEntry {
        code: "OUTSIDE_MEMBER_SCOPE",
        plain_sentence: "These changes are outside your assigned folders.",
        fix_label: "Restore Protected Files",
        fix_action_id: "restore_protected",
        auto_safe: true,
    },
    ErrorCatalogEntry {
        code: "RULES_SIGNATURE_INVALID",
        plain_sentence: "Project rules failed signature verification and posting is paused.",
        fix_label: "Refresh Rules",
        fix_action_id: "refresh_rules",
        auto_safe: true,
    },
    ErrorCatalogEntry {
        code: "RULES_VERSION_DOWNGRADE",
        plain_sentence: "The rules file is older than the latest verified version.",
        fix_label: "Refresh Rules",
        fix_action_id: "refresh_rules",
        auto_safe: true,
    },
    ErrorCatalogEntry {
        code: "PROJECT_FROZEN",
        plain_sentence: "The Owner paused posting while reviewing the project.",
        fix_label: "Check Status",
        fix_action_id: "refresh_status",
        auto_safe: true,
    },
    ErrorCatalogEntry {
        code: "REMOTE_MOVED",
        plain_sentence: "A teammate posted just before you; your changes are safe.",
        fix_label: "Retry Safely",
        fix_action_id: "retry_post",
        auto_safe: true,
    },
    ErrorCatalogEntry {
        code: "NETWORK_OFFLINE",
        plain_sentence: "No connection right now; your selection can stay queued.",
        fix_label: "Queue for Later",
        fix_action_id: "queue_offline",
        auto_safe: true,
    },
    ErrorCatalogEntry {
        code: "FILE_LOCKED_WINDOWS",
        plain_sentence: "Another program is holding a project file open.",
        fix_label: "Retry Safely",
        fix_action_id: "retry_op",
        auto_safe: true,
    },
    ErrorCatalogEntry {
        code: "PERMISSION_DENIED_LINUX",
        plain_sentence: "A project folder or file cannot be written due to permissions.",
        fix_label: "Open Project Folder",
        fix_action_id: "open_project",
        auto_safe: false,
    },
    ErrorCatalogEntry {
        code: "INOTIFY_LIMIT_LOW",
        plain_sentence: "Linux file-watch limits are too low for instant change detection.",
        fix_label: "Copy Fix Command",
        fix_action_id: "copy_inotify_cmd",
        auto_safe: false,
    },
    ErrorCatalogEntry {
        code: "KEYRING_UNAVAILABLE",
        plain_sentence: "No system keychain was found; an encrypted local vault is required.",
        fix_label: "Set Vault Passphrase",
        fix_action_id: "setup_vault_passphrase",
        auto_safe: false,
    },
    ErrorCatalogEntry {
        code: "CASE_COLLISION",
        plain_sentence: "Two files share the same name with different casing, which breaks Windows.",
        fix_label: "View Conflicting Files",
        fix_action_id: "open_details",
        auto_safe: false,
    },
    ErrorCatalogEntry {
        code: "DISK_FULL",
        plain_sentence: "Not enough free disk space to create a safety backup.",
        fix_label: "Open Backup Folder",
        fix_action_id: "open_backups",
        auto_safe: false,
    },
    ErrorCatalogEntry {
        code: "BINARY_CONFLICT",
        plain_sentence: "A teammate also changed this binary file; pick which copy to keep.",
        fix_label: "Choose Version",
        fix_action_id: "resolve_conflict",
        auto_safe: false,
    },
    ErrorCatalogEntry {
        code: "GIT_MISSING",
        plain_sentence: "The background sync engine is missing from this computer.",
        fix_label: "View Install Help",
        fix_action_id: "open_git_help",
        auto_safe: false,
    },
    ErrorCatalogEntry {
        code: "INVITE_INVALID_OR_EXPIRED",
        plain_sentence: "This invite key is invalid, expired, or already used.",
        fix_label: "Enter Another Key",
        fix_action_id: "reset_invite_input",
        auto_safe: false,
    },
    ErrorCatalogEntry {
        code: "CRASH_RECOVERY_NEEDED",
        plain_sentence: "The last sync stopped early; your files can be restored safely.",
        fix_label: "Recover Safely",
        fix_action_id: "run_recovery",
        auto_safe: true,
    },
];

pub fn lookup_error(code: &str) -> Option<&'static ErrorCatalogEntry> {
    ERROR_CATALOG.iter().find(|e| e.code == code)
}

/// Hidden technical concept -> plain UI term glossary.
pub const JARGON_GLOSSARY: &[(&str, &str)] = &[
    ("Commit", "Comment / Saved update"),
    ("Push", "Post"),
    ("Pull / Fetch + Merge", "Get Updates"),
    ("Stash", "Set aside unfinished work (invisible)"),
    ("Revert commit", "Undo change"),
    ("Branch / PR", "Approval request"),
    ("Tag / Milestone ref", "Save Point"),
    ("Pre-receive hook", "Server safety check"),
    ("Repository", "Project"),
    ("HEAD / OID", "Reference ID (Details drawer only)"),
    ("Conflict", "Overlapping edit"),
];
