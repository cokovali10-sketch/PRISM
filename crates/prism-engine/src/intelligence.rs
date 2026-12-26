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

/// Relationship certainty between grouped findings (never claims causation without proof).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelationKind {
    ConfirmedCausal,
    StrongCorrelation,
    PossibleRelation,
}

impl RelationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RelationKind::ConfirmedCausal => "confirmed_causal",
            RelationKind::StrongCorrelation => "strong_correlation",
            RelationKind::PossibleRelation => "possible_relation",
        }
    }
}

/// A root-cause cluster grouping findings sharing the same rule pattern across files.
#[derive(Debug, Clone)]
pub struct RootCauseGroup {
    pub id: String,
    pub rule_id: String,
    pub relation: RelationKind,
    pub count: usize,
    pub affected_files: Vec<String>,
    pub recommendation: String,
}

impl RootCauseGroup {
    pub fn to_json(&self) -> String {
        let files: Vec<String> = self
            .affected_files
            .iter()
            .map(|f| format!("\"{}\"", json_escape(f)))
            .collect();
        format!(
            "{{\"id\":\"{}\",\"rule_id\":\"{}\",\"relation\":\"{}\",\"count\":{},\"affected_files\":[{}],\"recommendation\":\"{}\"}}",
            json_escape(&self.id),
            json_escape(&self.rule_id),
            self.relation.as_str(),
            self.count,
            files.join(","),
            json_escape(&self.recommendation),
        )
    }
}

/// Group deduplicated findings by rule pattern into candidate root-cause clusters.
pub fn analyze_root_causes(report: &ScanReport) -> Vec<RootCauseGroup> {
    let mut by_rule: HashMap<String, Vec<&Finding>> = HashMap::new();
    let mut seen = HashSet::new();
    for f in &report.findings {
        if seen.insert(f.fingerprint.clone()) {
            by_rule.entry(f.rule_id.clone()).or_default().push(f);
        }
    }

    let mut groups: Vec<RootCauseGroup> = by_rule
        .into_iter()
        .map(|(rule_id, items)| {
            let mut files: Vec<String> = items
                .iter()
                .map(|f| f.file.replace('\\', "/"))
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            files.sort();
            let count = items.len();
            let relation = if count >= 2 && files.len() == 1 {
                RelationKind::StrongCorrelation
            } else {
                RelationKind::PossibleRelation
            };
            let rec = items
                .first()
                .map(|f| f.remediation.clone())
                .unwrap_or_default();
            RootCauseGroup {
                id: format!("rc:{}", rule_id.to_ascii_lowercase()),
                rule_id,
                relation,
                count,
                affected_files: files,
                recommendation: rec,
            }
        })
        .collect();

    groups.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    groups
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

        let rc = analyze_root_causes(&rep);
        assert_eq!(rc.len(), 1);
        assert_eq!(rc[0].count, 2);
        assert_eq!(rc[0].relation, RelationKind::PossibleRelation);
        assert!(rc[0].to_json().contains("rc:prism-sast-eval"));
    }
}
