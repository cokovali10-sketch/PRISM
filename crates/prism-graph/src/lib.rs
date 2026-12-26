//! Zero-dependency polyglot import-graph builder wired into `prism-math`.
//!
//! Extracts local module imports across Python, Rust, Go, and JS/TS files,
//! runs Tarjan SCC cycle detection, and ranks architectural blast radius via PageRank.

use prism_core::json_escape;
use prism_math::DirectedGraph;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "__pycache__",
    ".venv",
    "dist",
    "build",
];

/// Per-node architectural coupling metrics.
#[derive(Debug, Clone, PartialEq)]
pub struct NodeMetrics {
    pub file: String,
    pub fan_in: usize,
    pub fan_out: usize,
    pub pagerank: f64,
}

/// Complete architectural graph report for a project.
#[derive(Debug, Clone)]
pub struct GraphReport {
    pub files: Vec<String>,
    pub edge_count: usize,
    pub cycles: Vec<Vec<String>>,
    /// `(file_path, pagerank_score)` sorted descending.
    pub top_nodes: Vec<(String, f64)>,
    pub avg_fan_out: f64,
    pub max_fan_in: usize,
    pub max_fan_out: usize,
    pub node_metrics: Vec<NodeMetrics>,
}

impl GraphReport {
    pub fn to_json(&self) -> String {
        let cycles_json: Vec<String> = self
            .cycles
            .iter()
            .map(|c| {
                let items: Vec<String> = c
                    .iter()
                    .map(|s| format!("\"{}\"", json_escape(s)))
                    .collect();
                format!("[{}]", items.join(","))
            })
            .collect();
        let top_json: Vec<String> = self
            .top_nodes
            .iter()
            .map(|(f, pr)| format!("{{\"file\":\"{}\",\"pagerank\":{:.6}}}", json_escape(f), pr))
            .collect();
        let metrics_json: Vec<String> = self
            .node_metrics
            .iter()
            .take(20)
            .map(|m| {
                format!(
                    "{{\"file\":\"{}\",\"fan_in\":{},\"fan_out\":{},\"pagerank\":{:.6}}}",
                    json_escape(&m.file),
                    m.fan_in,
                    m.fan_out,
                    m.pagerank
                )
            })
            .collect();
        format!(
            "{{\"node_count\":{},\"edge_count\":{},\"avg_fan_out\":{:.3},\"max_fan_in\":{},\"max_fan_out\":{},\"cycles\":[{}],\"top_nodes\":[{}],\"node_metrics\":[{}]}}",
            self.files.len(),
            self.edge_count,
            self.avg_fan_out,
            self.max_fan_in,
            self.max_fan_out,
            cycles_json.join(","),
            top_json.join(","),
            metrics_json.join(","),
        )
    }
}

/// Analyze module dependencies under `root` using Tarjan SCC and PageRank.
pub fn analyze_dependency_graph(root: &Path) -> GraphReport {
    let mut raw_files: Vec<(String, String)> = Vec::new();
    collect_code_files(root, root, &mut raw_files);

    let files: Vec<String> = raw_files.iter().map(|(rel, _)| rel.clone()).collect();
    let mut stem_to_idx: HashMap<String, usize> = HashMap::new();
    for (idx, rel) in files.iter().enumerate() {
        let p = Path::new(rel);
        if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
            stem_to_idx.entry(stem.to_ascii_lowercase()).or_insert(idx);
        }
    }

    let mut graph = DirectedGraph::new(files.len());
    let mut edge_count = 0usize;

    for (from_idx, (rel, content)) in raw_files.iter().enumerate() {
        let ext = Path::new(rel)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        for imported in extract_import_tokens(content, &ext) {
            if let Some(&to_idx) = stem_to_idx.get(&imported) {
                if to_idx != from_idx && !graph.adj[from_idx].contains(&to_idx) {
                    graph.add_edge(from_idx, to_idx);
                    edge_count += 1;
                }
            }
        }
    }

    let cycles: Vec<Vec<String>> = graph
        .find_cycles()
        .into_iter()
        .map(|scc| scc.into_iter().map(|i| files[i].clone()).collect())
        .collect();

    let pr = graph.pagerank(0.85, 30);
    let mut fan_in = vec![0usize; files.len()];
    let mut fan_out = vec![0usize; files.len()];
    for (u, neighbors) in graph.adj.iter().enumerate() {
        fan_out[u] = neighbors.len();
        for &v in neighbors {
            fan_in[v] += 1;
        }
    }
    let avg_fan_out = if files.is_empty() {
        0.0
    } else {
        edge_count as f64 / files.len() as f64
    };
    let max_fan_in = fan_in.iter().copied().max().unwrap_or(0);
    let max_fan_out = fan_out.iter().copied().max().unwrap_or(0);

    let mut node_metrics: Vec<NodeMetrics> = files
        .iter()
        .enumerate()
        .map(|(i, f)| NodeMetrics {
            file: f.clone(),
            fan_in: fan_in[i],
            fan_out: fan_out[i],
            pagerank: pr[i],
        })
        .collect();
    node_metrics.sort_by(|a, b| {
        (b.fan_in + b.fan_out)
            .cmp(&(a.fan_in + a.fan_out))
            .then_with(|| {
                b.pagerank
                    .partial_cmp(&a.pagerank)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
    });

    let mut top_nodes: Vec<(String, f64)> = files.iter().cloned().zip(pr).collect();
    top_nodes.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    top_nodes.truncate(20);

    GraphReport {
        files,
        edge_count,
        cycles,
        top_nodes,
        avg_fan_out,
        max_fan_in,
        max_fan_out,
        node_metrics,
    }
}

fn extract_import_tokens(content: &str, ext: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for line in content.lines() {
        let t = line.trim();
        match ext {
            "py" => {
                if let Some(rest) = t.strip_prefix("from ") {
                    if let Some(mod_path) = rest.split_whitespace().next() {
                        if let Some(last) = mod_path.split('.').next_back() {
                            if !last.is_empty() {
                                tokens.push(last.to_ascii_lowercase());
                            }
                        }
                    }
                } else if let Some(rest) = t.strip_prefix("import ") {
                    if let Some(mod_path) = rest.split(',').next() {
                        let name = mod_path.split_whitespace().next().unwrap_or("");
                        if let Some(last) = name.split('.').next_back() {
                            tokens.push(last.to_ascii_lowercase());
                        }
                    }
                }
            }
            "rs" => {
                if let Some(rest) = t.strip_prefix("use ") {
                    let clean = rest.trim_end_matches(';');
                    for seg in clean.split("::") {
                        let s = seg.trim().trim_matches(|c| c == '{' || c == '}');
                        if !s.is_empty() && !matches!(s, "crate" | "super" | "self" | "std") {
                            tokens.push(s.to_ascii_lowercase());
                        }
                    }
                }
            }
            "js" | "ts" | "jsx" | "tsx" => {
                if t.starts_with("import ") && t.contains("from ") {
                    if let Some(path_part) = t.split("from ").nth(1) {
                        let clean = path_part
                            .trim()
                            .trim_matches(|c| c == '\'' || c == '"' || c == ';');
                        if let Some(last) = clean.rsplit('/').next() {
                            let stem = last.split('.').next().unwrap_or(last);
                            tokens.push(stem.to_ascii_lowercase());
                        }
                    }
                }
            }
            "go" if t.starts_with('"') && t.ends_with('"') => {
                let clean = t.trim_matches('"');
                if let Some(last) = clean.rsplit('/').next() {
                    tokens.push(last.to_ascii_lowercase());
                }
            }
            _ => {}
        }
    }
    tokens
}

fn collect_code_files(root: &Path, dir: &Path, out: &mut Vec<(String, String)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if ft.is_dir() {
            if SKIP_DIRS.contains(&name) {
                continue;
            }
            collect_code_files(root, &path, out);
        } else if ft.is_file() {
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if !matches!(ext, "py" | "rs" | "go" | "js" | "ts" | "jsx" | "tsx") {
                continue;
            }
            if let Ok(content) = fs::read_to_string(&path) {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .display()
                    .to_string()
                    .replace('\\', "/");
                out.push((rel, content));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prism_core::now_unix_ms;

    #[test]
    fn detects_python_import_cycle_and_ranks_nodes() {
        let dir = std::env::temp_dir().join(format!("prism_graph_{}", now_unix_ms()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("alpha.py"), "from beta import run_b\n").unwrap();
        fs::write(dir.join("beta.py"), "from alpha import run_a\n").unwrap();

        let rep = analyze_dependency_graph(&dir);
        assert_eq!(rep.files.len(), 2);
        assert_eq!(rep.edge_count, 2);
        assert_eq!(rep.cycles.len(), 1);
        assert_eq!(rep.max_fan_in, 1);
        assert_eq!(rep.max_fan_out, 1);
        assert!(rep.to_json().contains("alpha.py"));
        assert!(rep.to_json().contains("node_metrics"));

        let _ = fs::remove_dir_all(&dir);
    }
}
