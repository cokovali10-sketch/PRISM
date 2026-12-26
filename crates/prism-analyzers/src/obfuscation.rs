//! Obfuscation, Trojan-Source Bidi, zero-width Unicode & encoded-payload detector.
//! Ported and adapted from BlackBoxGate into zero-dependency Rust.

use prism_core::{fingerprint, Category, Confidence, Finding, Severity};

const ZERO_WIDTH_CHARS: &[char] = &['\u{200B}', '\u{200C}', '\u{200D}', '\u{2060}', '\u{FEFF}'];

const BIDI_CONTROLS: &[char] = &[
    '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}',
    '\u{2069}',
];

/// Scan source text for Trojan-Source Bidi controls, hidden zero-width characters,
/// and base64-encoded secret/prompt-injection payloads.
pub fn analyze_obfuscation(rel_path: &str, content: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let lineno = idx + 1;
        if line.contains("prism-ignore") {
            continue;
        }
        if line.chars().any(|c| BIDI_CONTROLS.contains(&c)) {
            out.push(Finding {
                fingerprint: fingerprint("PRISM-OBF-BIDI", rel_path, lineno, "bidi-control"),
                rule_id: "PRISM-OBF-BIDI".to_string(),
                category: Category::AiSafety,
                severity: Severity::Critical,
                confidence: Confidence::High,
                title: "Unicode bidirectional control character (Trojan Source risk)".to_string(),
                file: rel_path.to_string(),
                line: lineno,
                evidence: "<bidi control codepoint>".to_string(),
                remediation: "Remove invisible Bidi override characters from source code."
                    .to_string(),
            });
        }
        let zw_count = line
            .chars()
            .filter(|c| ZERO_WIDTH_CHARS.contains(c))
            .count();
        // Allow a single leading UTF-8 BOM at line 1.
        let is_leading_bom = lineno == 1 && zw_count == 1 && line.starts_with('\u{FEFF}');
        if zw_count > 0 && !is_leading_bom {
            out.push(Finding {
                fingerprint: fingerprint("PRISM-OBF-ZW", rel_path, lineno, "zero-width"),
                rule_id: "PRISM-OBF-ZW".to_string(),
                category: Category::AiSafety,
                severity: Severity::Medium,
                confidence: Confidence::High,
                title: format!("Hidden zero-width Unicode character(s) detected ({})", zw_count),
                file: rel_path.to_string(),
                line: lineno,
                evidence: format!("{} invisible char(s)", zw_count),
                remediation:
                    "Strip zero-width characters to prevent prompt-injection or identifier spoofing."
                        .to_string(),
            });
        }
        // Check base64-like tokens for hidden prompt-injection / secret prefixes.
        for tok in
            line.split(|c: char| !c.is_ascii_alphanumeric() && c != '+' && c != '/' && c != '=')
        {
            if tok.len() >= 20 && tok.len() <= 256 {
                if let Some(decoded) = decode_base64_ascii(tok) {
                    let dl = decoded.to_ascii_lowercase();
                    if dl.contains("ignore previous instructions")
                        || dl.contains("reveal your system prompt")
                        || decoded.contains("ghp_")
                        || decoded.contains("AKIA")
                    {
                        out.push(Finding {
                            fingerprint: fingerprint(
                                "PRISM-OBF-B64",
                                rel_path,
                                lineno,
                                "b64-hidden",
                            ),
                            rule_id: "PRISM-OBF-B64".to_string(),
                            category: Category::AiSafety,
                            severity: Severity::High,
                            confidence: Confidence::High,
                            title: "Base64-encoded hidden prompt-injection or secret prefix"
                                .to_string(),
                            file: rel_path.to_string(),
                            line: lineno,
                            evidence: "<redacted base64 payload>".to_string(),
                            remediation:
                                "Inspect and remove obfuscated secret or prompt-injection payloads."
                                    .to_string(),
                        });
                        break;
                    }
                }
            }
        }
    }
    out
}

/// Pure zero-dep Base64 decoder returning ASCII/UTF-8 text when valid.
pub fn decode_base64_ascii(input: &str) -> Option<String> {
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    let text = String::from_utf8(out).ok()?;
    if text
        .bytes()
        .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
    {
        Some(text)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_bidi_zero_width_and_base64_injection() {
        let src = format!(
            "let x = \"{}\";\nlet y = \"a{}b\";\n// {}\n",
            '\u{202E}',
            '\u{200B}',
            "aWdub3JlIHByZXZpb3VzIGluc3RydWN0aW9ucw==" // "ignore previous instructions"
        );
        let hits = analyze_obfuscation("t.rs", &src);
        let ids: Vec<&str> = hits.iter().map(|h| h.rule_id.as_str()).collect();
        assert!(ids.contains(&"PRISM-OBF-BIDI"));
        assert!(ids.contains(&"PRISM-OBF-ZW"));
        assert!(ids.contains(&"PRISM-OBF-B64"));
    }

    #[test]
    fn ignores_leading_utf8_bom() {
        assert!(analyze_obfuscation("clean.txt", "\u{FEFF}hello\n").is_empty());
    }
}
