//! Cross-Layer Correlation Graph unifying findings across code, dependencies,
//! binaries/archives, and storage/caches.
//!
//! Uses honest correlation labels (`strong_correlation`, `possible_relation`)
//! instead of claiming unverified causality.

use prism_core::{Category, Finding};

/// A node in PRISM's cross-layer diagnostic graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerNode {
    pub layer: String,
    pub label: String,
    pub severity_weight: u32,
}

/// A cross-layer link tying two independent diagnostic layers together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossLayerChain {
    pub id: String,
    pub layers: Vec<String>,
    pub relation: &'static str,
    pub summary: String,
}

/// Combined cross-layer diagnostic summary for a target.
#[derive(Debug, Clone, Default)]
pub struct CrossLayerReport {
    pub nodes: Vec<LayerNode>,
    pub chains: Vec<CrossLayerChain>,
    pub overall_layers_active: usize,
}

/// Correlate findings across source code, dependency graph, storage/caches, and archives.
pub fn correlate_layers(
    findings: &[Finding],
    dependency_cycles: usize,
    high_fanout_modules: usize,
    cache_bytes: u64,
    duplicate_groups: usize,
    archive_alerts: usize,
) -> CrossLayerReport {
    let mut nodes = Vec::new();
    let mut chains = Vec::new();

    let secret_count = findings
        .iter()
        .filter(|f| f.category == Category::Secrets)
        .count();
    let sast_count = findings
        .iter()
        .filter(|f| f.category == Category::Sast)
        .count();
    let ai_count = findings
        .iter()
        .filter(|f| f.category == Category::AiSafety)
        .count();

    if secret_count > 0 || sast_count > 0 || ai_count > 0 {
        nodes.push(LayerNode {
            layer: "source".into(),
            label: format!(
                "secrets={} sast={} ai_safety={}",
                secret_count, sast_count, ai_count
            ),
            severity_weight: (secret_count * 3 + sast_count * 2 + ai_count * 2) as u32,
        });
    }
    if dependency_cycles > 0 || high_fanout_modules > 0 {
        nodes.push(LayerNode {
            layer: "architecture".into(),
            label: format!(
                "cycles={} high_fanout={}",
                dependency_cycles, high_fanout_modules
            ),
            severity_weight: (dependency_cycles * 3 + high_fanout_modules) as u32,
        });
    }
    if cache_bytes >= 50 * 1024 * 1024 || duplicate_groups > 0 {
        nodes.push(LayerNode {
            layer: "storage".into(),
            label: format!(
                "cache_mb={:.1} dup_groups={}",
                cache_bytes as f64 / (1024.0 * 1024.0),
                duplicate_groups
            ),
            severity_weight: duplicate_groups.min(10) as u32,
        });
    }
    if archive_alerts > 0 {
        nodes.push(LayerNode {
            layer: "archive".into(),
            label: format!("alerts={}", archive_alerts),
            severity_weight: (archive_alerts * 4) as u32,
        });
    }

    if (secret_count > 0 || sast_count > 0) && (dependency_cycles > 0 || high_fanout_modules > 0) {
        chains.push(CrossLayerChain {
            id: "X-LAYER-SRC-ARCH".into(),
            layers: vec!["source".into(), "architecture".into()],
            relation: "strong_correlation",
            summary: format!(
                "Security findings (secrets={}, sast={}) coexist with structural hotspots (cycles={}, high_fanout={}) — blast radius may be amplified.",
                secret_count, sast_count, dependency_cycles, high_fanout_modules
            ),
        });
    }
    if secret_count > 0 && (cache_bytes >= 50 * 1024 * 1024 || duplicate_groups > 0) {
        chains.push(CrossLayerChain {
            id: "X-LAYER-SRC-STORAGE".into(),
            layers: vec!["source".into(), "storage".into()],
            relation: "possible_relation",
            summary: format!(
                "Secrets detected alongside large/duplicated storage (dup_groups={}) — sensitive files may be duplicated in caches or backups.",
                duplicate_groups
            ),
        });
    }
    if archive_alerts > 0 && (sast_count > 0 || ai_count > 0) {
        chains.push(CrossLayerChain {
            id: "X-LAYER-ARCHV-SRC".into(),
            layers: vec!["archive".into(), "source".into()],
            relation: "strong_correlation",
            summary: format!(
                "Archive anomalies ({}) coincide with source/AI-safety findings ({}) — inspect packaged artifacts before execution.",
                archive_alerts,
                sast_count + ai_count
            ),
        });
    }

    let overall_layers_active = nodes.len();
    CrossLayerReport {
        nodes,
        chains,
        overall_layers_active,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prism_core::{Confidence, Severity};

    #[test]
    fn correlates_source_architecture_storage_and_archive_layers() {
        let f = Finding {
            fingerprint: "fp1".into(),
            rule_id: "PRISM-SEC-AWS".into(),
            category: Category::Secrets,
            severity: Severity::Critical,
            confidence: Confidence::High,
            title: "AWS key".into(),
            file: "cfg.py".into(),
            line: 1,
            evidence: "AKIA...".into(),
            remediation: "Rotate key".into(),
        };
        let rep = correlate_layers(&[f], 2, 1, 120 * 1024 * 1024, 3, 1);
        assert_eq!(rep.overall_layers_active, 4);
        assert!(rep.chains.iter().any(|c| c.id == "X-LAYER-SRC-ARCH"));
        assert!(rep.chains.iter().any(|c| c.id == "X-LAYER-SRC-STORAGE"));
    }
}
