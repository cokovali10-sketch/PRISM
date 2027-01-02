//! Zero-dependency SemVer 2.0 version parser & range matcher (`<`, `<=`, `>`, `>=`, `=`, `^`, `~`).

/// Parsed `major.minor.patch` version (optional leading `v` stripped).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl SemVer {
    /// Parse a version string like `"1.2.3"`, `"v2.4"`, or `"4.17.20-alpha.1"` (pre-release stripped for core comparison).
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim().trim_start_matches(['v', 'V']);
        let core = s.split(['-', '+']).next()?;
        let mut parts = core.split('.');
        let major = parts.next()?.parse::<u64>().ok()?;
        let minor = parts
            .next()
            .map(|p| p.parse::<u64>().ok())
            .unwrap_or(Some(0))?;
        let patch = parts
            .next()
            .map(|p| p.parse::<u64>().ok())
            .unwrap_or(Some(0))?;
        Some(Self {
            major,
            minor,
            patch,
        })
    }
}

/// Evaluate whether `version` satisfies a comma/space-separated SemVer constraint expression.
pub fn matches_range(version: SemVer, expr: &str) -> bool {
    let trimmed = expr.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return true;
    }
    trimmed
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .all(|clause| match_single_clause(version, clause))
}

fn match_single_clause(v: SemVer, clause: &str) -> bool {
    if let Some(rest) = clause.strip_prefix(">=") {
        SemVer::parse(rest).is_some_and(|t| v >= t)
    } else if let Some(rest) = clause.strip_prefix("<=") {
        SemVer::parse(rest).is_some_and(|t| v <= t)
    } else if let Some(rest) = clause.strip_prefix("!=") {
        SemVer::parse(rest).is_some_and(|t| v != t)
    } else if let Some(rest) = clause.strip_prefix('>') {
        SemVer::parse(rest).is_some_and(|t| v > t)
    } else if let Some(rest) = clause.strip_prefix('<') {
        SemVer::parse(rest).is_some_and(|t| v < t)
    } else if let Some(rest) = clause.strip_prefix('=') {
        SemVer::parse(rest).is_some_and(|t| v == t)
    } else if let Some(rest) = clause.strip_prefix('^') {
        SemVer::parse(rest).is_some_and(|t| {
            let upper = if t.major > 0 {
                SemVer {
                    major: t.major + 1,
                    minor: 0,
                    patch: 0,
                }
            } else if t.minor > 0 {
                SemVer {
                    major: 0,
                    minor: t.minor + 1,
                    patch: 0,
                }
            } else {
                SemVer {
                    major: 0,
                    minor: 0,
                    patch: t.patch + 1,
                }
            };
            v >= t && v < upper
        })
    } else if let Some(rest) = clause.strip_prefix('~') {
        SemVer::parse(rest).is_some_and(|t| {
            let upper = SemVer {
                major: t.major,
                minor: t.minor + 1,
                patch: 0,
            };
            v >= t && v < upper
        })
    } else {
        SemVer::parse(clause).is_some_and(|t| v == t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_evaluates_semver_ranges() {
        let v = SemVer::parse("v4.17.20").unwrap();
        assert!(matches_range(v, "<4.17.21"));
        assert!(matches_range(v, ">=4.17.0, <4.17.21"));
        assert!(!matches_range(v, ">=4.17.21"));
        assert!(matches_range(v, "^4.0.0"));
        assert!(!matches_range(v, "^5.0.0"));
        assert!(matches_range(v, "~4.17.0"));
        assert!(!matches_range(v, "~4.18.0"));
        assert!(matches_range(SemVer::parse("0.2.5").unwrap(), "^0.2.1"));
        assert!(!matches_range(SemVer::parse("0.3.0").unwrap(), "^0.2.1"));
    }
}
