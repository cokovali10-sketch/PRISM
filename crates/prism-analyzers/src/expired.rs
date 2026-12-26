//! Detector for expired dates, stale markers, and end-of-life metadata in configs/docs/code.

use prism_core::{fingerprint, Category, Confidence, Finding, Severity};

/// Scan text for expired ISO dates (`YYYY-MM-DD`) on lines mentioning expiry/EOL keywords.
/// Compares against `current_year_month_day` (e.g. `(2026, 12, 26)`).
pub fn analyze_expired_with_date(
    rel_path: &str,
    content: &str,
    today: (u32, u32, u32),
) -> Vec<Finding> {
    let mut out = Vec::new();
    const KEYWORDS: &[&str] = &[
        "expires",
        "expiry",
        "expiration",
        "valid_until",
        "valid-until",
        "not_after",
        "notafter",
        "eol",
        "deprecated_after",
        "end_of_life",
    ];

    for (idx, line) in content.lines().enumerate() {
        let lineno = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.contains("prism-ignore") {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if !KEYWORDS.iter().any(|kw| lower.contains(kw)) {
            continue;
        }
        if let Some(date) = extract_iso_date(trimmed) {
            if date < today {
                let preview: String = trimmed.chars().take(80).collect();
                out.push(Finding {
                    fingerprint: fingerprint("PRISM-EXP-DATE", rel_path, lineno, &preview),
                    rule_id: "PRISM-EXP-DATE".to_string(),
                    category: Category::Config,
                    severity: Severity::Medium,
                    confidence: Confidence::Medium,
                    title: format!(
                        "Expired date detected ({:04}-{:02}-{:02})",
                        date.0, date.1, date.2
                    ),
                    file: rel_path.to_string(),
                    line: lineno,
                    evidence: preview,
                    remediation:
                        "Renew, rotate, or remove the expired certificate/policy/config entry."
                            .to_string(),
                });
            }
        }
    }
    out
}

/// Extract the first plausible `YYYY-MM-DD` tuple from `s`.
fn extract_iso_date(s: &str) -> Option<(u32, u32, u32)> {
    let b = s.as_bytes();
    if b.len() < 10 {
        return None;
    }
    for i in 0..=b.len() - 10 {
        if b[i + 4] == b'-'
            && b[i + 7] == b'-'
            && b[i..i + 4].iter().all(u8::is_ascii_digit)
            && b[i + 5..i + 7].iter().all(u8::is_ascii_digit)
            && b[i + 8..i + 10].iter().all(u8::is_ascii_digit)
        {
            let y = std::str::from_utf8(&b[i..i + 4])
                .ok()?
                .parse::<u32>()
                .ok()?;
            let m = std::str::from_utf8(&b[i + 5..i + 7])
                .ok()?
                .parse::<u32>()
                .ok()?;
            let d = std::str::from_utf8(&b[i + 8..i + 10])
                .ok()?
                .parse::<u32>()
                .ok()?;
            if (2000..=2100).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&d) {
                return Some((y, m, d));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_expired_dates_and_ignores_future_dates() {
        let cfg = "cert_expires = \"2024-05-01\"\ntoken_valid_until = \"2030-01-01\"\n";
        let hits = analyze_expired_with_date("tls.toml", cfg, (2026, 12, 26));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, "PRISM-EXP-DATE");
        assert!(hits[0].title.contains("2024-05-01"));
    }

    #[test]
    fn ignores_non_expiry_dates_and_prism_ignore() {
        let cfg = "created_at = \"2020-01-01\"\nexpires = \"2021-01-01\" # prism-ignore\n";
        assert!(analyze_expired_with_date("meta.toml", cfg, (2026, 12, 26)).is_empty());
    }
}
