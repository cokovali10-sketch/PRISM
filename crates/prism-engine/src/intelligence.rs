//! Cross-Analyzer Intelligence: deduplicates findings and correlates them with
//! dependency-graph PageRank blast radius to prioritize remediation.

use prism_core::{json_escape, Confidence, Finding, ScanReport, Severity};
use std::collections::{HashMap, HashSet};

/// A deduplicated, blast-radius-weighted risk item.
#[derive(Debug, Clone)]
pub struct CorrelatedRisk {
    pub file: String,
    pub rule_id: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub pagerank_pct: f64,
    pub composite_score: f64,
    pub title: String,
    pub evidence_kind: &'static str,
}

/// Correlated report combining static findings with optional `(file, pagerank)` weights.
#[derive(Debug, Clone, Default)]
pub struct IntelligenceReport {
    pub raw_findings: usize,
    pub unique_findings: usize,
    pub duplicates_removed: usize,
    pub prioritized: Vec<CorrelatedRisk>,
}

impl IntelligenceReport {
    pub fn to_json(&self) -> String {
        let items: Vec<String> = self
            .prioritized
            .iter()
            .take(50)
            .map(|r| {
                format!(
                    "{{\"file\":\"{}\",\"rule_id\":\"{}\",\"severity\":\"{}\",\"confidence\":\"{}\",\"evidence_kind\":\"{}\",\"pagerank_pct\":{:.2},\"composite_score\":{:.2},\"title\":\"{}\"}}",
                    json_escape(&r.file),
                    json_escape(&r.rule_id),
                    r.severity.as_str(),
                    r.confidence.as_str(),
                    r.evidence_kind,
                    r.pagerank_pct,
                    r.composite_score,
                    json_escape(&r.title),
                )
            })
            .collect();
        format!(
            "{{\"raw_findings\":{},\"unique_findings\":{},\"duplicates_removed\":{},\"prioritized\":[{}]}}",
            self.raw_findings,
            self.unique_findings,
            self.duplicates_removed,
            items.join(","),
        )
    }
}

/// Deduplicate findings and rank them by severity × confidence × (1 + PageRank blast radius).
pub fn correlate_findings(
    report: &ScanReport,
    pagerank_nodes: &[(String, f64)],
) -> IntelligenceReport {
    let mut pr_map: HashMap<String, f64> = HashMap::new();
    for (file, score) in pagerank_nodes {
        pr_map.insert(file.replace('\\', "/"), *score);
    }

    let mut seen: HashSet<String> = HashSet::new();
    let mut unique: Vec<&Finding> = Vec::new();
    for f in &report.findings {
        if seen.insert(f.fingerprint.clone()) {
            unique.push(f);
        }
    }

    let raw_findings = report.findings.len();
    let unique_findings = unique.len();
    let duplicates_removed = raw_findings.saturating_sub(unique_findings);

    let mut prioritized: Vec<CorrelatedRisk> = unique
        .into_iter()
        .map(|f| {
            let norm = f.file.replace('\\', "/");
            let pr = pr_map.get(&norm).copied().unwrap_or(0.0);
            let sev_w = match f.severity {
                Severity::Critical => 100.0,
                Severity::High => 70.0,
                Severity::Medium => 40.0,
                Severity::Low => 15.0,
                Severity::Info => 5.0,
            };
            let conf_w = match f.confidence {
                Confidence::High => 1.0,
                Confidence::Medium => 0.75,
                Confidence::Low => 0.5,
            };
            let evidence_kind = if f.confidence == Confidence::High {
                "high_confidence_static_match"
            } else {
                "heuristic_hint"
            };
            let composite_score = sev_w * conf_w * (1.0 + pr * 2.0);
            CorrelatedRisk {
                file: f.file.clone(),
                rule_id: f.rule_id.clone(),
                severity: f.severity,
                confidence: f.confidence,
                pagerank_pct: pr * 100.0,
                composite_score,
                title: f.title.clone(),
                evidence_kind,
            }
        })
        .collect();

    prioritized.sort_by(|a, b| {
        b.composite_score
            .partial_cmp(&a.composite_score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    IntelligenceReport {
        raw_findings,
        unique_findings,
        duplicates_removed,
        prioritized,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deduplicates_and_boosts_high_pagerank_files() {
        let f1 = Finding {
            fingerprint: "dup1".into(),
            rule_id: "PRISM-SAST-EVAL".into(),
            category: prism_core::Category::Sast,
            severity: Severity::High,
            confidence: Confidence::High,
            title: "eval".into(),
            file: "core.py".into(),
            line: 1,
            evidence: "eval(x)".into(),
            remediation: "fix".into(),
        };
        let f2 = Finding {
            fingerprint: "dup2".into(),
            file: "leaf.py".into(),
            ..f1.clone()
        };
        let rep = ScanReport::build(".".into(), "full".into(), 2, 1, vec![f1.clone(), f1, f2]);
        let pr = vec![("core.py".into(), 0.45), ("leaf.py".into(), 0.05)];
        let intel = correlate_findings(&rep, &pr);
        assert_eq!(intel.raw_findings, 3);
        assert_eq!(intel.unique_findings, 2);
        assert_eq!(intel.duplicates_removed, 1);
        assert_eq!(intel.prioritized[0].file, "core.py");
        assert!(intel.prioritized[0].composite_score > intel.prioritized[1].composite_score);
    }
}
