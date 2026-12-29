//! Core finding model, health scoring, baseline/diff helpers, and JSON/SARIF/Markdown exporters.

pub mod audit_log;
pub mod metrics;
pub mod plugin;

use std::time::{SystemTime, UNIX_EPOCH};

/// Risk severity level of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low | Severity::Info => "note",
        }
    }

    pub fn penalty(self) -> u32 {
        match self {
            Severity::Critical => 15,
            Severity::High => 8,
            Severity::Medium => 3,
            Severity::Low => 1,
            Severity::Info => 0,
        }
    }
}

/// How confident PRISM is that a finding is a real issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        }
    }
}

/// High-level analyzer category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Category {
    Secrets,
    Sast,
    Config,
    Privacy,
    Quality,
    AiSafety,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Secrets => "secrets",
            Category::Sast => "sast",
            Category::Config => "config",
            Category::Privacy => "privacy",
            Category::Quality => "quality",
            Category::AiSafety => "ai-safety",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "secrets" => Some(Category::Secrets),
            "sast" => Some(Category::Sast),
            "config" => Some(Category::Config),
            "privacy" => Some(Category::Privacy),
            "quality" => Some(Category::Quality),
            "ai-safety" | "aisafety" | "ai" => Some(Category::AiSafety),
            _ => None,
        }
    }
}

/// Metadata describing a registered PRISM analyzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyzerMeta {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub category: Category,
    pub version: &'static str,
    pub supported_targets: &'static [&'static str],
}

impl AnalyzerMeta {
    pub fn to_json(&self) -> String {
        let targets: Vec<String> = self
            .supported_targets
            .iter()
            .map(|t| format!("\"{}\"", json_escape(t)))
            .collect();
        format!(
            "{{\"id\":\"{}\",\"name\":\"{}\",\"description\":\"{}\",\"category\":\"{}\",\"version\":\"{}\",\"supported_targets\":[{}]}}",
            json_escape(self.id),
            json_escape(self.name),
            json_escape(self.description),
            self.category.as_str(),
            json_escape(self.version),
            targets.join(","),
        )
    }
}

/// Composable interface implemented by PRISM file analyzers.
pub trait Analyzer: Send + Sync {
    fn metadata(&self) -> AnalyzerMeta;
    fn is_applicable(&self, rel_path: &str) -> bool;
    fn analyze(&self, rel_path: &str, content: &str) -> Vec<Finding>;
}

/// Normalized finding produced by any PRISM analyzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub fingerprint: String,
    pub rule_id: String,
    pub category: Category,
    pub severity: Severity,
    pub confidence: Confidence,
    pub title: String,
    pub file: String,
    pub line: usize,
    /// Always redacted for secrets/PII.
    pub evidence: String,
    pub remediation: String,
}

/// Summary counts and project health scores (combined, security, and quality).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanSummary {
    pub files_scanned: usize,
    pub total_findings: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    pub score: u8,
    pub grade: char,
    pub security_score: u8,
    pub security_grade: char,
    pub quality_score: u8,
    pub quality_grade: char,
}

/// Complete scan report.
#[derive(Debug, Clone)]
pub struct ScanReport {
    pub target: String,
    pub preset: String,
    pub timestamp_ms: u128,
    pub duration_ms: u128,
    pub summary: ScanSummary,
    pub findings: Vec<Finding>,
}

impl ScanReport {
    pub fn build(
        target: String,
        preset: String,
        files_scanned: usize,
        duration_ms: u128,
        findings: Vec<Finding>,
    ) -> Self {
        let mut s = ScanSummary {
            files_scanned,
            total_findings: findings.len(),
            ..ScanSummary::default()
        };
        let mut penalty = 0u32;
        let mut sec_penalty = 0u32;
        let mut qual_penalty = 0u32;
        for f in &findings {
            match f.severity {
                Severity::Critical => s.critical += 1,
                Severity::High => s.high += 1,
                Severity::Medium => s.medium += 1,
                Severity::Low => s.low += 1,
                Severity::Info => s.info += 1,
            }
            let p = f.severity.penalty();
            penalty = penalty.saturating_add(p);
            if f.category == Category::Quality {
                qual_penalty = qual_penalty.saturating_add(p);
            } else {
                sec_penalty = sec_penalty.saturating_add(p);
            }
        }
        let grade_for = |sc: u8| match sc {
            90..=100 => 'A',
            75..=89 => 'B',
            60..=74 => 'C',
            40..=59 => 'D',
            _ => 'F',
        };
        let score = 100u32.saturating_sub(penalty.min(100)) as u8;
        let sec_score = 100u32.saturating_sub(sec_penalty.min(100)) as u8;
        let qual_score = 100u32.saturating_sub(qual_penalty.min(100)) as u8;
        s.score = score;
        s.grade = grade_for(score);
        s.security_score = sec_score;
        s.security_grade = grade_for(sec_score);
        s.quality_score = qual_score;
        s.quality_grade = grade_for(qual_score);
        Self {
            target,
            preset,
            timestamp_ms: now_unix_ms(),
            duration_ms,
            summary: s,
            findings,
        }
    }

    pub fn explain_scores(&self) -> String {
        let mut high_conf = 0usize;
        let mut med_conf = 0usize;
        let mut low_conf = 0usize;
        for f in &self.findings {
            match f.confidence {
                Confidence::High => high_conf += 1,
                Confidence::Medium => med_conf += 1,
                Confidence::Low => low_conf += 1,
            }
        }
        format!(
            "{{\"security_score\":{},\"quality_score\":{},\"confidence_counts\":{{\"high\":{},\"medium\":{},\"low\":{}}},\"note\":\"quality_score currently reflects Category::Quality findings only; graph/log/SQLite metrics are reported separately.\"}}",
            self.summary.security_score,
            self.summary.quality_score,
            high_conf,
            med_conf,
            low_conf
        )
    }

    pub fn to_json(&self) -> String {
        let items: Vec<String> = self
            .findings
            .iter()
            .map(|f| {
                format!(
                    "{{\"fingerprint\":\"{}\",\"rule_id\":\"{}\",\"category\":\"{}\",\"severity\":\"{}\",\"confidence\":\"{}\",\"title\":\"{}\",\"file\":\"{}\",\"line\":{},\"evidence\":\"{}\",\"remediation\":\"{}\"}}",
                    json_escape(&f.fingerprint),
                    json_escape(&f.rule_id),
                    f.category.as_str(),
                    f.severity.as_str(),
                    f.confidence.as_str(),
                    json_escape(&f.title),
                    json_escape(&f.file),
                    f.line,
                    json_escape(&f.evidence),
                    json_escape(&f.remediation),
                )
            })
            .collect();
        format!(
            "{{\"target\":\"{}\",\"preset\":\"{}\",\"timestamp_ms\":{},\"duration_ms\":{},\"summary\":{{\"files_scanned\":{},\"total_findings\":{},\"critical\":{},\"high\":{},\"medium\":{},\"low\":{},\"info\":{},\"score\":{},\"grade\":\"{}\",\"security_score\":{},\"security_grade\":\"{}\",\"quality_score\":{},\"quality_grade\":\"{}\"}},\"findings\":[{}]}}",
            json_escape(&self.target),
            json_escape(&self.preset),
            self.timestamp_ms,
            self.duration_ms,
            self.summary.files_scanned,
            self.summary.total_findings,
            self.summary.critical,
            self.summary.high,
            self.summary.medium,
            self.summary.low,
            self.summary.info,
            self.summary.score,
            self.summary.grade,
            self.summary.security_score,
            self.summary.security_grade,
            self.summary.quality_score,
            self.summary.quality_grade,
            items.join(","),
        )
    }

    pub fn to_sarif(&self, version: &str) -> String {
        let results: Vec<String> = self
            .findings
            .iter()
            .map(|f| {
                format!(
                    "{{\"ruleId\":\"{}\",\"level\":\"{}\",\"message\":{{\"text\":\"{}: {}\"}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":\"{}\"}},\"region\":{{\"startLine\":{}}}}}}}]}}",
                    json_escape(&f.rule_id),
                    f.severity.sarif_level(),
                    json_escape(&f.title),
                    json_escape(&f.evidence),
                    json_escape(&f.file.replace('\\', "/")),
                    f.line.max(1),
                )
            })
            .collect();
        format!(
            "{{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{{\"tool\":{{\"driver\":{{\"name\":\"PRISM\",\"version\":\"{}\"}}}},\"results\":[{}]}}]}}",
            json_escape(version),
            results.join(","),
        )
    }

    pub fn to_markdown(&self) -> String {
        let mut out = format!(
            "# PRISM Scan Report\n\n\
            - **Target:** `{}`\n\
            - **Preset:** `{}`\n\
            - **Security Score:** **{}/100 (Grade {})**\n\
            - **Quality Score:** **{}/100 (Grade {})**\n\
            - **Combined Score:** **{}/100 (Grade {})**\n\
            - **Files Scanned:** {}\n\
            - **Duration:** {} ms\n\
            - **Findings:** {} (Critical: {}, High: {}, Medium: {}, Low: {}, Info: {})\n\n\
            | Severity | Category | Rule | Location | Title | Evidence |\n\
            |---|---|---|---|---|---|\n",
            self.target,
            self.preset,
            self.summary.security_score,
            self.summary.security_grade,
            self.summary.quality_score,
            self.summary.quality_grade,
            self.summary.score,
            self.summary.grade,
            self.summary.files_scanned,
            self.duration_ms,
            self.summary.total_findings,
            self.summary.critical,
            self.summary.high,
            self.summary.medium,
            self.summary.low,
            self.summary.info,
        );
        for f in &self.findings {
            out.push_str(&format!(
                "| {} | {} | `{}` | `{}:{}` | {} | `{}` |\n",
                f.severity.as_str().to_uppercase(),
                f.category.as_str(),
                f.rule_id,
                f.file,
                f.line,
                f.title.replace('|', "\\|"),
                f.evidence
                    .replace('|', "\\|")
                    .chars()
                    .take(60)
                    .collect::<String>(),
            ));
        }
        out
    }

    /// Render a standalone, offline, XSS-safe Glassmorphism HTML report.
    pub fn to_html(&self, version: &str) -> String {
        let mut rows = String::new();
        for f in &self.findings {
            let sev = f.severity.as_str();
            rows.push_str(&format!(
                "<tr><td><span class=\"pill {sev}\">{}</span></td><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}:{}</td><td>{}</td><td class=\"mono ev\">{}</td></tr>\n",
                sev.to_uppercase(),
                html_escape(f.category.as_str()),
                html_escape(&f.rule_id),
                html_escape(&f.file),
                f.line,
                html_escape(&f.title),
                html_escape(&f.evidence.chars().take(120).collect::<String>()),
            ));
        }
        if rows.is_empty() {
            rows.push_str("<tr><td colspan=\"6\" class=\"empty\">No findings reported by enabled analyzers. (Zero findings does not prove absence of unknown vulnerabilities.)</td></tr>");
        }
        format!(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>PRISM v{ver} Report — {tgt}</title><style>\
            :root{{color-scheme:dark;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif}}\
            body{{margin:0;min-height:100vh;background:radial-gradient(circle at 15% 15%,#1e293b,#090d16 55%);color:#e2e8f0;padding:32px 20px}}\
            .wrap{{max-width:1180px;margin:0 auto}}\
            .glass{{background:rgba(255,255,255,.05);backdrop-filter:blur(16px);border:1px solid rgba(255,255,255,.12);border-radius:16px;padding:20px 24px;margin-bottom:18px}}\
            h1{{margin:0 0 6px;font-size:24px;letter-spacing:.3px}}.sub{{color:#94a3b8;font-size:13px}}\
            .grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(165px,1fr));gap:12px;margin-top:16px}}\
            .card{{background:rgba(15,23,42,.55);border:1px solid rgba(255,255,255,.08);border-radius:12px;padding:14px}}\
            .lbl{{font-size:11px;text-transform:uppercase;color:#94a3b8;letter-spacing:.8px}}.val{{font-size:26px;font-weight:700;margin-top:4px}}\
            .A{{color:#34d399}}.B{{color:#60a5fa}}.C{{color:#fbbf24}}.D,.F{{color:#f87171}}\
            table{{width:100%;border-collapse:collapse;font-size:13px}}th,td{{text-align:left;padding:10px 8px;border-bottom:1px solid rgba(255,255,255,.08);vertical-align:top}}\
            th{{color:#94a3b8;font-weight:600;font-size:11px;text-transform:uppercase}}.mono{{font-family:ui-monospace,Consolas,monospace;font-size:12px}}.ev{{color:#cbd5e1;max-width:260px;word-break:break-all}}\
            .pill{{padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600}}.critical{{background:#7f1d1d;color:#fecaca}}.high{{background:#7c2d12;color:#fed7aa}}.medium{{background:#713f12;color:#fef08a}}.low{{background:#1e3a8a;color:#bfdbfe}}.info{{background:#334155;color:#cbd5e1}}\
            .empty{{text-align:center;color:#94a3b8;padding:28px}}\
            </style></head><body><div class=\"wrap\">\
            <div class=\"glass\"><h1>PRISM v{ver} Diagnostic Report</h1><div class=\"sub\">Target: <span class=\"mono\">{tgt}</span> · Preset: {preset} · {files} files · {ms} ms</div>\
            <div class=\"grid\">\
            <div class=\"card\"><div class=\"lbl\">Security Score</div><div class=\"val {sg}\">{ss}/100 ({sg})</div></div>\
            <div class=\"card\"><div class=\"lbl\">Quality Score</div><div class=\"val {qg}\">{qs}/100 ({qg})</div></div>\
            <div class=\"card\"><div class=\"lbl\">Combined</div><div class=\"val {cg}\">{cs}/100 ({cg})</div></div>\
            <div class=\"card\"><div class=\"lbl\">Findings</div><div class=\"val\">{tot}</div></div>\
            </div></div>\
            <div class=\"glass\" style=\"overflow-x:auto\"><table><thead><tr><th>Severity</th><th>Category</th><th>Rule</th><th>Location</th><th>Title</th><th>Evidence</th></tr></thead><tbody>{rows}</tbody></table></div>\
            <div class=\"sub\" style=\"text-align:center\">Generated locally by PRISM v{ver} · Zero external dependencies · Offline report</div>\
            </div></body></html>",
            ver = html_escape(version),
            tgt = html_escape(&self.target),
            preset = html_escape(&self.preset),
            files = self.summary.files_scanned,
            ms = self.duration_ms,
            ss = self.summary.security_score,
            sg = self.summary.security_grade,
            qs = self.summary.quality_score,
            qg = self.summary.quality_grade,
            cs = self.summary.score,
            cg = self.summary.grade,
            tot = self.summary.total_findings,
            rows = rows,
        )
    }

    /// Generate a crisp shields-style vector SVG badge for READMEs.
    pub fn to_svg_badge(&self) -> String {
        let color = match self.summary.security_grade {
            'A' => "#22c55e",
            'B' => "#3b82f6",
            'C' => "#eab308",
            _ => "#ef4444",
        };
        let right = format!(
            "sec {} ({}/100)",
            self.summary.security_grade, self.summary.security_score
        );
        format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"196\" height=\"22\" role=\"img\" aria-label=\"PRISM: {right}\">\
            <linearGradient id=\"g\" x2=\"0\" y2=\"100%\"><stop offset=\"0\" stop-color=\"#fff\" stop-opacity=\".15\"/><stop offset=\"1\" stop-opacity=\".1\"/></linearGradient>\
            <clipPath id=\"r\"><rect width=\"196\" height=\"22\" rx=\"4\" fill=\"#fff\"/></clipPath>\
            <g clip-path=\"url(#r)\"><rect width=\"62\" height=\"22\" fill=\"#0f172a\"/><rect x=\"62\" width=\"134\" height=\"22\" fill=\"{color}\"/><rect width=\"196\" height=\"22\" fill=\"url(#g)\"/></g>\
            <g fill=\"#fff\" text-anchor=\"middle\" font-family=\"Verdana,Geneva,sans-serif\" font-size=\"11\" font-weight=\"600\">\
            <text x=\"31\" y=\"15\">PRISM</text><text x=\"129\" y=\"15\">{right}</text></g></svg>"
        )
    }
}

/// Escape special HTML characters to prevent XSS in generated reports.
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Deterministic short fingerprint for baseline matching (FNV-1a 64-bit).
pub fn fingerprint(rule_id: &str, file: &str, line: usize, evidence: &str) -> String {
    let input = format!(
        "{}|{}|{}|{}",
        rule_id,
        file.replace('\\', "/"),
        line,
        evidence
    );
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in input.bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{:016x}", hash)
}

pub fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_health_score_and_exports_formats() {
        let f = Finding {
            fingerprint: fingerprint("PRISM-SEC-001", "a.py", 1, "ghp_***"),
            rule_id: "PRISM-SEC-001".to_string(),
            category: Category::Secrets,
            severity: Severity::Critical,
            confidence: Confidence::High,
            title: "GitHub Token".to_string(),
            file: "a.py".to_string(),
            line: 1,
            evidence: "ghp_***".to_string(),
            remediation: "Revoke and rotate token".to_string(),
        };
        let r = ScanReport::build(".".to_string(), "full".to_string(), 3, 12, vec![f]);
        assert_eq!(r.summary.score, 85);
        assert_eq!(r.summary.grade, 'B');
        assert_eq!(r.summary.security_score, 85);
        assert_eq!(r.summary.quality_score, 100);
        assert!(r.to_json().contains("security_score"));
        assert!(r.to_json().contains("PRISM-SEC-001"));
        assert!(r.to_sarif("0.1.0").contains("2.1.0"));
        assert!(r.to_markdown().contains("Grade B"));
        assert!(r.explain_scores().contains("security_score"));
    }

    #[test]
    fn scoring_calibration_isolates_security_and_quality() {
        let q = Finding {
            fingerprint: fingerprint("PRISM-QUAL-TODO", "a.py", 2, "TODO"),
            rule_id: "PRISM-QUAL-TODO".to_string(),
            category: Category::Quality,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: "Debt".to_string(),
            file: "a.py".to_string(),
            line: 2,
            evidence: "TODO".to_string(),
            remediation: "Clean up".to_string(),
        };
        let rep = ScanReport::build(".".into(), "full".into(), 1, 1, vec![q]);
        assert_eq!(rep.summary.security_score, 100);
        assert_eq!(rep.summary.quality_score, 99);
        assert_eq!(rep.summary.score, 99);
    }
}
