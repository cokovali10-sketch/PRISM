//! Lightweight cross-file C/C++ call-graph & inter-procedural taint summary.
//!
//! Zero external dependencies; uses `tokenizer::tokenize` so comments and string
//! literals never create false call edges. Identifies:
//! - Function definitions and call edges across multiple `.c`/`.h` files.
//! - Functions that ingest untrusted input (`has_source`).
//! - Functions that reach sensitive sinks (`has_sink`).
//! - Multi-hop inter-procedural chains `source_fn -> ... -> sink_fn` (BFS).

use crate::tokenizer::{tokenize, TokenKind};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const TAINT_SOURCES: &[&str] = &["copy_from_user", "getenv", "fgets", "read", "recv"];
const TAINT_SINKS: &[&str] = &[
    "malloc", "kmalloc", "kzalloc", "vmalloc", "realloc", "memcpy", "memmove", "system", "popen",
    "strcpy", "strcat", "sprintf",
];
const KEYWORDS: &[&str] = &[
    "if", "for", "while", "switch", "return", "sizeof", "else", "do", "case", "typedef", "struct",
    "enum", "union",
];

/// Summary of a single C function across a codebase.
#[derive(Debug, Clone, Default)]
pub struct FuncSummary {
    pub file: String,
    pub calls: BTreeSet<String>,
    pub has_source: bool,
    pub has_sink: bool,
}

/// Cross-file call-graph summary and discovered source-to-sink paths.
#[derive(Debug, Clone, Default)]
pub struct CallGraphReport {
    pub functions: BTreeMap<String, FuncSummary>,
    pub taint_paths: Vec<Vec<String>>,
}

/// Build an inter-procedural call graph across `(file_name, source_code)` pairs.
pub fn build_call_graph(files: &[(&str, &str)]) -> CallGraphReport {
    let mut functions: BTreeMap<String, FuncSummary> = BTreeMap::new();

    for &(fname, src) in files {
        let tokens = tokenize(src);
        let mut depth: i32 = 0;
        let mut current_fn: Option<String> = None;
        let mut i = 0usize;

        while i < tokens.len() {
            match &tokens[i].kind {
                TokenKind::LBrace => {
                    if depth == 0 {
                        // Look backward for the nearest `(...)` preceding `{` to find the function name.
                        if let Some(def_name) = find_preceding_func_name(&tokens, i) {
                            current_fn = Some(def_name.clone());
                            functions.entry(def_name).or_insert_with(|| FuncSummary {
                                file: fname.to_string(),
                                ..FuncSummary::default()
                            });
                        }
                    }
                    depth += 1;
                }
                TokenKind::RBrace => {
                    depth -= 1;
                    if depth <= 0 {
                        depth = 0;
                        current_fn = None;
                    }
                }
                TokenKind::Ident(name) if depth > 0 => {
                    if let Some(next) = tokens.get(i + 1) {
                        if next.kind == TokenKind::LParen {
                            if let Some(ref cur) = current_fn {
                                if let Some(summary) = functions.get_mut(cur) {
                                    if TAINT_SOURCES.contains(&name.as_str()) {
                                        summary.has_source = true;
                                    }
                                    if TAINT_SINKS.contains(&name.as_str()) {
                                        summary.has_sink = true;
                                    }
                                    if name != cur && !KEYWORDS.contains(&name.as_str()) {
                                        summary.calls.insert(name.clone());
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }

    let mut taint_paths = Vec::new();
    let sources: Vec<String> = functions
        .iter()
        .filter(|(_, s)| s.has_source)
        .map(|(n, _)| n.clone())
        .collect();

    for src_fn in sources {
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut q: VecDeque<Vec<String>> = VecDeque::new();
        visited.insert(src_fn.clone());
        q.push_back(vec![src_fn]);

        while let Some(path) = q.pop_front() {
            if path.len() > 6 || taint_paths.len() >= 50 {
                continue;
            }
            let last = path.last().unwrap();
            if let Some(summary) = functions.get(last) {
                if summary.has_sink && path.len() >= 2 {
                    taint_paths.push(path.clone());
                    continue;
                }
                for next in &summary.calls {
                    if functions.contains_key(next) && visited.insert(next.clone()) {
                        let mut p2 = path.clone();
                        p2.push(next.clone());
                        q.push_back(p2);
                    }
                }
            }
        }
    }

    CallGraphReport {
        functions,
        taint_paths,
    }
}

fn find_preceding_func_name(
    tokens: &[crate::tokenizer::Token],
    brace_idx: usize,
) -> Option<String> {
    let mut j = brace_idx;
    if j == 0 {
        return None;
    }
    j -= 1;
    if tokens[j].kind != TokenKind::RParen {
        return None;
    }
    let mut paren_depth = 1i32;
    while j > 0 && paren_depth > 0 {
        j -= 1;
        match tokens[j].kind {
            TokenKind::RParen => paren_depth += 1,
            TokenKind::LParen => paren_depth -= 1,
            _ => {}
        }
    }
    if paren_depth != 0 || j == 0 {
        return None;
    }
    if let TokenKind::Ident(name) = &tokens[j - 1].kind {
        if !KEYWORDS.contains(&name.as_str()) {
            return Some(name.clone());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_cross_file_source_to_sink_taint_path() {
        let f1 = r#"
void handle_input(char *buf) {
    read(0, buf, 128);
    parse_payload(buf);
}
"#;
        let f2 = r#"
void parse_payload(char *p) {
    char dst[64];
    strcpy(dst, p);
}
"#;
        let cg = build_call_graph(&[("net.c", f1), ("parse.c", f2)]);
        assert!(cg.functions.contains_key("handle_input"));
        assert!(cg.functions.contains_key("parse_payload"));
        assert!(
            cg.taint_paths
                .iter()
                .any(|p| p == &vec!["handle_input".to_string(), "parse_payload".to_string()]),
            "expected cross-file path, got {:?}",
            cg.taint_paths
        );
    }
}
