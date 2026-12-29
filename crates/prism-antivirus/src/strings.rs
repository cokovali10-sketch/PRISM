//! Zero-dependency printable ASCII string extractor & security indicator scanner for binaries.
//!
//! Operates strictly on bounded in-memory byte slices (never executes binaries).
//! Flags suspicious runtime indicators frequently embedded in droppers, scripts,
//! or accidentally compiled into executables (redacting secret-like values).

/// A single indicator extracted from printable binary strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringIndicator {
    pub rule_id: &'static str,
    pub severity: &'static str,
    pub description: &'static str,
    pub snippet: String,
}

const MIN_STR_LEN: usize = 6;
const MAX_STRINGS: usize = 8_000;

/// Extract printable ASCII strings (length >= 6) from raw binary bytes.
pub fn extract_ascii_strings(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = Vec::new();

    for &b in bytes {
        if (0x20..=0x7e).contains(&b) {
            cur.push(b);
        } else {
            if cur.len() >= MIN_STR_LEN {
                if let Ok(s) = String::from_utf8(std::mem::take(&mut cur)) {
                    out.push(s);
                    if out.len() >= MAX_STRINGS {
                        return out;
                    }
                }
            }
            cur.clear();
        }
    }
    if cur.len() >= MIN_STR_LEN && out.len() < MAX_STRINGS {
        if let Ok(s) = String::from_utf8(cur) {
            out.push(s);
        }
    }
    out
}

/// Extract printable UTF-16LE wide strings (common in Windows PE binaries).
pub fn extract_utf16le_strings(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    let mut i = 0usize;

    while i + 1 < bytes.len() {
        let lo = bytes[i];
        let hi = bytes[i + 1];
        if hi == 0 && (0x20..=0x7e).contains(&lo) {
            cur.push(lo);
            i += 2;
        } else {
            if cur.len() >= MIN_STR_LEN {
                if let Ok(s) = String::from_utf8(std::mem::take(&mut cur)) {
                    out.push(s);
                    if out.len() >= MAX_STRINGS {
                        return out;
                    }
                }
            }
            cur.clear();
            i += if hi == 0 && lo == 0 { 2 } else { 1 };
        }
    }
    if cur.len() >= MIN_STR_LEN && out.len() < MAX_STRINGS {
        if let Ok(s) = String::from_utf8(cur) {
            out.push(s);
        }
    }
    out
}

/// Scan extracted ASCII and UTF-16LE binary strings for suspicious indicators.
pub fn scan_binary_strings(bytes: &[u8]) -> Vec<StringIndicator> {
    let mut strings = extract_ascii_strings(bytes);
    strings.extend(extract_utf16le_strings(bytes));
    let mut hits = Vec::new();
    let mut seen_rules = std::collections::HashSet::new();

    for s in strings {
        let lower = s.to_ascii_lowercase();
        let mut push_once = |rule_id: &'static str,
                             severity: &'static str,
                             description: &'static str,
                             snippet: String| {
            if seen_rules.insert(rule_id) {
                hits.push(StringIndicator {
                    rule_id,
                    severity,
                    description,
                    snippet,
                });
            }
        };

        if lower.contains("currentversion\\run") || lower.contains("currentversion/run") {
            push_once(
                "AV-STR-PERSIST-RUN",
                "suspicious",
                "Windows Run-key persistence path embedded in binary",
                truncate_clean(&s, 80),
            );
        }
        if lower.contains("schtasks /create") || lower.contains("schtasks.exe /create") {
            push_once(
                "AV-STR-SCHTASKS",
                "suspicious",
                "Scheduled task creation command embedded in binary",
                truncate_clean(&s, 80),
            );
        }
        if lower.contains("invoke-expression")
            || (lower.contains("powershell") && lower.contains("-encodedcommand"))
        {
            push_once(
                "AV-STR-PS-EXEC",
                "suspicious",
                "PowerShell dynamic/encoded execution string embedded in binary",
                truncate_clean(&s, 80),
            );
        }
        if s.contains("BEGIN RSA PRIVATE KEY") || s.contains("BEGIN PRIVATE KEY") {
            push_once(
                "AV-STR-EMBEDDED-KEY",
                "suspicious",
                "Private key PEM header embedded inside binary (redacted)",
                "-----BEGIN *** PRIVATE KEY-----".to_string(),
            );
        }
        if let Some(pos) = s.find("AKIA") {
            let tail = &s[pos..];
            if tail.len() >= 20
                && tail[4..20]
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                push_once(
                    "AV-STR-AWS-KEY",
                    "suspicious",
                    "AWS-style access key ID embedded inside binary (redacted)",
                    format!("AKIA***{}", &tail[16..20]),
                );
            }
        }
    }

    hits
}

fn truncate_clean(s: &str, max: usize) -> String {
    let trimmed = s.trim();
    if trimmed.len() <= max {
        trimmed.to_string()
    } else {
        let mut end = max;
        while !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &trimmed[..end])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_strings_and_detects_redacted_indicators() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&[0x00, 0x01, 0x02]);
        blob.extend_from_slice(b"Software\\Microsoft\\Windows\\CurrentVersion\\Run");
        blob.extend_from_slice(&[0x00, 0xff]);
        blob.extend_from_slice(b"AKIA9B8C7D6E5F4A3B2C");
        blob.extend_from_slice(&[0x00]);
        let hits = scan_binary_strings(&blob);
        assert!(hits.iter().any(|h| h.rule_id == "AV-STR-PERSIST-RUN"));
        let aws = hits.iter().find(|h| h.rule_id == "AV-STR-AWS-KEY").unwrap();
        assert!(aws.snippet.contains("AKIA***"));
        assert!(!aws.snippet.contains("9B8C7D6E"));
    }

    #[test]
    fn extracts_utf16le_powershell_indicator() {
        let wide: Vec<u8> = "powershell -EncodedCommand"
            .bytes()
            .flat_map(|b| [b, 0x00])
            .collect();
        let hits = scan_binary_strings(&wide);
        assert!(hits.iter().any(|h| h.rule_id == "AV-STR-PS-EXEC"));
    }
}
