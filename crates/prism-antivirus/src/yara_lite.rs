//! Zero-dependency `YARA-lite` hex-pattern matcher with `??` byte wildcards & `N of them` conditions.

/// A compiled hex pattern token: `Some(byte)` for exact match, `None` for `??` wildcard.
pub type HexPattern = Vec<Option<u8>>;

/// Declarative YARA-lite rule combining hex patterns, minimum match count, and optional size cap.
#[derive(Debug, Clone)]
pub struct YaraLiteRule {
    pub id: &'static str,
    pub description: &'static str,
    pub hex_patterns: Vec<&'static str>,
    pub min_matches: usize,
    pub max_filesize: Option<usize>,
}

/// Parse a space-separated hex pattern string (e.g. `"4D 5A ?? ?? 50 45"`).
pub fn parse_hex_pattern(spec: &str) -> Option<HexPattern> {
    let mut out = Vec::new();
    for tok in spec.split_whitespace() {
        if tok == "??" {
            out.push(None);
        } else if tok.len() == 2 {
            out.push(Some(u8::from_str_radix(tok, 16).ok()?));
        } else {
            return None;
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Return `true` if `pat` occurs anywhere in `haystack`.
pub fn matches_hex_pattern(haystack: &[u8], pat: &[Option<u8>]) -> bool {
    if pat.is_empty() || pat.len() > haystack.len() {
        return false;
    }
    haystack.windows(pat.len()).any(|w| {
        w.iter()
            .zip(pat.iter())
            .all(|(&b, p)| p.is_none_or(|x| x == b))
    })
}

/// Evaluate a slice of [`YaraLiteRule`] rules against raw bytes.
pub fn scan_yara_lite(bytes: &[u8], rules: &[YaraLiteRule]) -> Vec<(&'static str, &'static str)> {
    let mut hits = Vec::new();
    for r in rules {
        if r.max_filesize.is_some_and(|cap| bytes.len() > cap) {
            continue;
        }
        let mut count = 0usize;
        for spec in &r.hex_patterns {
            if let Some(pat) = parse_hex_pattern(spec) {
                if matches_hex_pattern(bytes, &pat) {
                    count += 1;
                }
            }
        }
        if count >= r.min_matches {
            hits.push((r.id, r.description));
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_wildcard_hex_patterns_and_n_of_them() {
        let rules = vec![YaraLiteRule {
            id: "YL-PE-STUB",
            description: "DOS MZ + PE marker pattern",
            hex_patterns: vec!["4D 5A ?? ?? 50 45", "DE AD BE EF"],
            min_matches: 1,
            max_filesize: Some(1024),
        }];
        let sample = [0x4D, 0x5A, 0x90, 0x00, 0x50, 0x45, 0x00, 0x00];
        let hits = scan_yara_lite(&sample, &rules);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0, "YL-PE-STUB");

        let clean = [0x01, 0x02, 0x03, 0x04];
        assert!(scan_yara_lite(&clean, &rules).is_empty());

        let too_big = vec![0x4D; 2048];
        assert!(scan_yara_lite(&too_big, &rules).is_empty());
    }
}
