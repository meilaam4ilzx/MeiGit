use crate::path::canonical_fold_key;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DependencyNote {
    pub source_file: String,
    pub referenced_target: String,
    pub touches_locked: bool,
    pub note: String,
}

/// Pluggable lightweight language adapter trait (avoids 15+ MB tree-sitter grammars).
pub trait LanguageAdapter: Send + Sync {
    fn id(&self) -> &'static str;
    fn supports(&self, path: &str) -> bool;
    fn extract_references(&self, content: &str) -> Vec<String>;
}

pub struct RustAdapter;
impl LanguageAdapter for RustAdapter {
    fn id(&self) -> &'static str {
        "rust"
    }
    fn supports(&self, path: &str) -> bool {
        path.ends_with(".rs")
    }
    fn extract_references(&self, content: &str) -> Vec<String> {
        let mut refs = Vec::new();
        for line in content.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("use ") {
                if let Some(tok) = rest.split([';', '{']).next() {
                    refs.push(tok.trim().replace("::", "/"));
                }
            } else if let Some(rest) = t.strip_prefix("mod ") {
                if let Some(tok) = rest.split(';').next() {
                    refs.push(tok.trim().to_string());
                }
            }
        }
        refs
    }
}

pub struct JsTsAdapter;
impl LanguageAdapter for JsTsAdapter {
    fn id(&self) -> &'static str {
        "js_ts"
    }
    fn supports(&self, path: &str) -> bool {
        [".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"]
            .iter()
            .any(|ext| path.ends_with(ext))
    }
    fn extract_references(&self, content: &str) -> Vec<String> {
        let mut refs = Vec::new();
        for line in content.lines() {
            let t = line.trim();
            if (t.starts_with("import ") || t.contains("require("))
                && (t.contains('"') || t.contains('\''))
            {
                if let Some(quoted) = extract_last_quoted(t) {
                    refs.push(quoted);
                }
            }
        }
        refs
    }
}

pub struct PythonAdapter;
impl LanguageAdapter for PythonAdapter {
    fn id(&self) -> &'static str {
        "python"
    }
    fn supports(&self, path: &str) -> bool {
        path.ends_with(".py")
    }
    fn extract_references(&self, content: &str) -> Vec<String> {
        let mut refs = Vec::new();
        for line in content.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("from ") {
                if let Some(mod_name) = rest.split_whitespace().next() {
                    refs.push(mod_name.replace('.', "/"));
                }
            } else if let Some(rest) = t.strip_prefix("import ") {
                if let Some(mod_name) = rest.split([' ', ',']).next() {
                    refs.push(mod_name.replace('.', "/"));
                }
            }
        }
        refs
    }
}

pub struct CSharpAdapter;
impl LanguageAdapter for CSharpAdapter {
    fn id(&self) -> &'static str {
        "csharp"
    }
    fn supports(&self, path: &str) -> bool {
        path.ends_with(".cs")
    }
    fn extract_references(&self, content: &str) -> Vec<String> {
        let mut refs = Vec::new();
        for line in content.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("using ") {
                if let Some(ns) = rest.split(';').next() {
                    if !ns.contains('=') {
                        refs.push(ns.trim().replace('.', "/"));
                    }
                }
            }
        }
        refs
    }
}

pub struct GenericAdapter;
impl LanguageAdapter for GenericAdapter {
    fn id(&self) -> &'static str {
        "generic"
    }
    fn supports(&self, _path: &str) -> bool {
        true
    }
    fn extract_references(&self, content: &str) -> Vec<String> {
        let mut refs = Vec::new();
        for line in content.lines() {
            let t = line.trim();
            if (t.starts_with("#include") || t.contains("res://") || t.contains("Assets/"))
                && (t.contains('"') || t.contains('\''))
            {
                if let Some(q) = extract_last_quoted(t) {
                    refs.push(q);
                }
            }
        }
        refs
    }
}

fn extract_last_quoted(line: &str) -> Option<String> {
    let quote = if line.contains('"') { '"' } else { '\'' };
    let parts: Vec<&str> = line.split(quote).collect();
    if parts.len() >= 3 {
        Some(parts[parts.len() - 2].to_string())
    } else {
        None
    }
}

pub fn default_adapters() -> Vec<Box<dyn LanguageAdapter>> {
    vec![
        Box::new(RustAdapter),
        Box::new(JsTsAdapter),
        Box::new(PythonAdapter),
        Box::new(CSharpAdapter),
        Box::new(GenericAdapter),
    ]
}

/// Analyze a set of `(repo_path, file_text)` pairs against locked prefixes and
/// selected Models to surface dependency notes and partial-post warnings.
pub fn scan_dependencies(
    files: &[(String, String)],
    locked_prefixes: &[String],
) -> Vec<DependencyNote> {
    let adapters = default_adapters();
    let norm_locked: Vec<String> = locked_prefixes
        .iter()
        .map(|p| {
            canonical_fold_key(p)
                .trim_end_matches("/**")
                .trim_end_matches("/*")
                .trim_end_matches('/')
                .to_string()
        })
        .filter(|s| !s.is_empty())
        .collect();

    let mut seen = BTreeSet::new();
    let mut notes = Vec::new();

    let generic = GenericAdapter;
    for (path, content) in files {
        let adapter: &dyn LanguageAdapter = adapters
            .iter()
            .find(|a| a.supports(path))
            .map(|b| b.as_ref())
            .unwrap_or(&generic);
        for raw_ref in adapter.extract_references(content) {
            let ref_fold = canonical_fold_key(&raw_ref);
            let touches_locked = norm_locked
                .iter()
                .any(|lp| ref_fold.contains(lp) || ref_fold.starts_with(lp));
            if touches_locked && seen.insert((path.clone(), raw_ref.clone())) {
                notes.push(DependencyNote {
                    source_file: path.clone(),
                    referenced_target: raw_ref.clone(),
                    touches_locked: true,
                    note: format!(
                        "{} references protected area '{}' — check before posting.",
                        path, raw_ref
                    ),
                });
            }
        }
    }

    notes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_reference_to_locked_hub_area() {
        let files = vec![(
            "Models/Combat/hud_bridge.ts".to_string(),
            "import { renderHud } from '../../Hub/renderer';\n".to_string(),
        )];
        let notes = scan_dependencies(&files, &["Hub/**".into(), "Visual/**".into()]);
        assert_eq!(notes.len(), 1);
        assert!(notes[0].touches_locked);
    }
}
