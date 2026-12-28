use std::collections::HashMap;
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

/// Max UTF-16 code units permitted for a repo-relative path so Windows checkouts
/// keep headroom below the legacy 260-char MAX_PATH limit (even with a ~20-char root).
pub const MAX_RELATIVE_PATH_UTF16: usize = 240;

const WINDOWS_RESERVED_BASENAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PathError {
    #[error("path is empty")]
    Empty,
    #[error("path contains null or control characters: {0}")]
    ControlChar(String),
    #[error("path must be relative, not absolute: {0}")]
    Absolute(String),
    #[error("path contains backslash separator: {0}")]
    Backslash(String),
    #[error("path contains parent traversal segment: {0}")]
    Traversal(String),
    #[error("path contains character invalid on Windows ('{ch}'): {path}")]
    IllegalWindowsChar { ch: char, path: String },
    #[error("path segment is a Windows reserved device name ('{segment}'): {path}")]
    ReservedWindowsName { segment: String, path: String },
    #[error("path segment ends with a dot or space ('{segment}'): {path}")]
    TrailingDotOrSpace { segment: String, path: String },
    #[error("path exceeds {max} UTF-16 units ({len}): {path}")]
    TooLong { len: usize, max: usize, path: String },
    #[error("symlinks are blocked by project policy: {0}")]
    SymlinkBlocked(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Collision {
    pub kind: CollisionKind,
    pub canonical_key: String,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollisionKind {
    CaseFold,
    UnicodeNormalization,
}

/// Normalize a path string into canonical POSIX `/` separators and Unicode NFC.
/// Does NOT accept traversal or illegal characters; use `validate_repo_path` for security checks.
pub fn normalize_nfc_posix(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let collapsed = replaced
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect::<Vec<_>>()
        .join("/");
    collapsed.nfc().collect()
}

/// Canonical match key for cross-OS glob/lock evaluation and collision detection:
/// Unicode NFC, POSIX `/`, lowercase folded.
pub fn canonical_fold_key(raw: &str) -> String {
    normalize_nfc_posix(raw).to_lowercase()
}

/// Strict validation for any repository-relative path coming from local scans,
/// zip manifests, or remote pushes (`pre-receive` hook).
/// Rejects anything unsafe or impossible to check out cleanly on Windows or Linux.
pub fn validate_repo_path(raw: &str) -> Result<String, PathError> {
    if raw.is_empty() {
        return Err(PathError::Empty);
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(PathError::ControlChar(raw.to_string()));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(PathError::Absolute(raw.to_string()));
    }
    // Windows drive prefix (e.g., C:/foo or C:foo)
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(PathError::Absolute(raw.to_string()));
    }
    if raw.contains('\\') {
        return Err(PathError::Backslash(raw.to_string()));
    }

    let mut clean_segments = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(PathError::Traversal(raw.to_string()));
        }
        if seg.ends_with('.') || seg.ends_with(' ') {
            return Err(PathError::TrailingDotOrSpace {
                segment: seg.to_string(),
                path: raw.to_string(),
            });
        }
        for ch in seg.chars() {
            if matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*') {
                return Err(PathError::IllegalWindowsChar {
                    ch,
                    path: raw.to_string(),
                });
            }
        }
        let stem = seg.split('.').next().unwrap_or(seg).trim_end();
        let upper = stem.to_ascii_uppercase();
        if WINDOWS_RESERVED_BASENAMES.contains(&upper.as_str()) {
            return Err(PathError::ReservedWindowsName {
                segment: seg.to_string(),
                path: raw.to_string(),
            });
        }
        clean_segments.push(seg.nfc().collect::<String>());
    }

    if clean_segments.is_empty() {
        return Err(PathError::Empty);
    }

    let normalized = clean_segments.join("/");
    let utf16_len = normalized.encode_utf16().count();
    if utf16_len > MAX_RELATIVE_PATH_UTF16 {
        return Err(PathError::TooLong {
            len: utf16_len,
            max: MAX_RELATIVE_PATH_UTF16,
            path: normalized,
        });
    }

    Ok(normalized)
}

/// Detect case-fold collisions (`Model.bin` vs `model.bin`) and Unicode NFC/NFD
/// collisions (`café` vs `cafe\u{0301}`) across a full repository path listing.
pub fn detect_path_collisions(paths: &[String]) -> Vec<Collision> {
    let mut by_nfc: HashMap<String, Vec<String>> = HashMap::new();
    let mut by_fold: HashMap<String, Vec<String>> = HashMap::new();

    for p in paths {
        let nfc = p.nfc().collect::<String>();
        let fold = nfc.to_lowercase();
        by_nfc.entry(nfc).or_default().push(p.clone());
        by_fold.entry(fold).or_default().push(p.clone());
    }

    let mut collisions = Vec::new();
    for (key, mut list) in by_nfc {
        if list.len() > 1 {
            list.sort();
            collisions.push(Collision {
                kind: CollisionKind::UnicodeNormalization,
                canonical_key: key,
                paths: list,
            });
        }
    }
    for (key, mut list) in by_fold {
        if list.len() > 1 {
            let distinct_nfc = list
                .iter()
                .map(|p| p.nfc().collect::<String>())
                .collect::<std::collections::HashSet<_>>();
            if distinct_nfc.len() > 1 {
                list.sort();
                collisions.push(Collision {
                    kind: CollisionKind::CaseFold,
                    canonical_key: key,
                    paths: list,
                });
            }
        }
    }

    collisions.sort_by(|a, b| a.canonical_key.cmp(&b.canonical_key));
    collisions
}

/// Convert a string into a safe filename token valid on both Windows and Linux,
/// preserving NFC Unicode characters (including Vietnamese diacritics).
pub fn sanitize_filename_token(input: &str, max_chars: usize) -> String {
    let nfc: String = input.nfc().collect();
    let mut out = String::new();
    let mut prev_sep = false;

    for ch in nfc.chars() {
        let invalid = ch.is_control()
            || matches!(
                ch,
                '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*'
            );
        if invalid || ch.is_whitespace() {
            if !prev_sep && !out.is_empty() {
                out.push('-');
                prev_sep = true;
            }
        } else {
            out.push(ch);
            prev_sep = false;
        }
    }

    let trimmed = out
        .trim_matches(|c: char| c == '-' || c == '.' || c == ' ')
        .chars()
        .take(max_chars)
        .collect::<String>();
    let cleaned = trimmed.trim_end_matches(['.', ' ', '-']).to_string();

    if cleaned.is_empty() {
        return "Item".to_string();
    }

    let upper_stem = cleaned
        .split('.')
        .next()
        .unwrap_or(&cleaned)
        .to_ascii_uppercase();
    if WINDOWS_RESERVED_BASENAMES.contains(&upper_stem.as_str()) {
        format!("_{cleaned}")
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn rejects_windows_hazards() {
        assert!(matches!(
            validate_repo_path("Models/CON"),
            Err(PathError::ReservedWindowsName { .. })
        ));
        assert!(matches!(
            validate_repo_path("Models/nul.txt"),
            Err(PathError::ReservedWindowsName { .. })
        ));
        assert!(matches!(
            validate_repo_path("Models/foo."),
            Err(PathError::TrailingDotOrSpace { .. })
        ));
        assert!(matches!(
            validate_repo_path("Models/foo "),
            Err(PathError::TrailingDotOrSpace { .. })
        ));
        assert!(matches!(
            validate_repo_path("Models/a:b.txt"),
            Err(PathError::IllegalWindowsChar { .. })
        ));
        assert!(matches!(
            validate_repo_path("Models/../Secret.txt"),
            Err(PathError::Traversal(_))
        ));
        assert!(matches!(
            validate_repo_path("Models\\Combat\\a.rs"),
            Err(PathError::Backslash(_))
        ));
        assert!(matches!(
            validate_repo_path("C:/Windows/file.txt"),
            Err(PathError::Absolute(_))
        ));
    }

    #[test]
    fn accepts_vietnamese_and_normalizes_nfc() {
        let nfd = "Models/C\u{0061}\u{0301}cChi\u{00ea}\u{0301}n/hero.rs";
        let normalized = validate_repo_path(nfd).expect("valid path");
        assert_eq!(normalized, "Models/CácChiến/hero.rs");
    }

    #[test]
    fn detects_case_and_unicode_collisions() {
        let paths = vec![
            "Models/Hero.rs".to_string(),
            "Models/hero.rs".to_string(),
            "Models/café.txt".to_string(),
            "Models/cafe\u{0301}.txt".to_string(),
        ];
        let cols = detect_path_collisions(&paths);
        assert_eq!(cols.len(), 2);
        assert!(cols.iter().any(|c| c.kind == CollisionKind::CaseFold));
        assert!(cols
            .iter()
            .any(|c| c.kind == CollisionKind::UnicodeNormalization));
    }

    proptest! {
        #[test]
        fn sanitizer_never_emits_windows_illegal_chars(s in ".*") {
            let out = sanitize_filename_token(&s, 40);
            prop_assert!(!out.is_empty());
            prop_assert!(!out.ends_with('.') && !out.ends_with(' '));
            for ch in ['<', '>', ':', '"', '/', '\\', '|', '?', '*'] {
                prop_assert!(!out.contains(ch));
            }
            prop_assert!(!out.chars().any(|c| c.is_control()));
        }
    }
}
