//! Structural static rules for SQL injection, weak cryptography, and hardcoded JWTs.

use prism_core::{fingerprint, Category, Confidence, Finding, Severity};

/// Analyze source lines (with comments already stripped by caller) for SQLi, weak crypto, and JWTs.
pub fn analyze_web_sec(rel_path: &str, content: &str) -> Vec<Finding> {
    let lower_path = rel_path.to_ascii_lowercase();
    if lower_path.ends_with(".md") || lower_path.ends_with(".txt") || lower_path.ends_with(".svg") {
        return Vec::new();
    }
    let mut out = Vec::new();

    for (idx, line) in content.lines().enumerate() {
        let lineno = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.contains("prism-ignore")
        {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains(".contains(\"")
            || lower.contains(".starts_with(\"")
            || lower.starts_with('"')
        {
            continue;
        }
        let preview: String = trimmed.chars().take(80).collect();

        // 1. Dynamic SQL injection sinks (f-string, string concat, or Rust format!)
        let is_sql_call = lower.contains(".execute(")
            || lower.contains(".query(")
            || lower.contains("cursor.execute(");
        let is_sql_kw = lower.contains("select ")
            || lower.contains("insert ")
            || lower.contains("update ")
            || lower.contains("delete ");
        let is_dynamic_sql = lower.contains("execute(f\"")
            || lower.contains("execute(f'")
            || lower.contains("format!(\"")
            || lower.contains("format!('")
            || lower.contains(" + ");
        if is_sql_call && is_sql_kw && is_dynamic_sql {
            push(
                &mut out,
                "PRISM-SAST-SQLI",
                Category::Sast,
                Severity::High,
                Confidence::Medium,
                "Potential SQL injection via dynamic query construction",
                rel_path,
                lineno,
                &preview,
                "Use parameterized queries / prepared statements instead of string interpolation.",
            );
        }

        // 2. Weak legacy cryptography / ECB mode
        if lower.contains("mode_ecb")
            || lower.contains("des.new(")
            || lower.contains("arc4.new(")
            || lower.contains("cipher.new(key, cipher.mode_ecb")
        {
            push(
                &mut out,
                "PRISM-SAST-WEAK-CRYPTO",
                Category::Sast,
                Severity::Medium,
                Confidence::High,
                "Weak legacy cipher or ECB mode detected",
                rel_path,
                lineno,
                &preview,
                "Use AES-256-GCM or ChaCha20-Poly1305 with a unique random nonce per message.",
            );
        }

        // 3. Hardcoded JWT token (`eyJ...` with 3 dot-separated segments)
        if let Some(pos) = trimmed.find("eyJ") {
            let tok: String = trimmed[pos..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                .collect();
            let parts: Vec<&str> = tok.split('.').collect();
            if parts.len() == 3 && tok.len() >= 40 && parts.iter().all(|p| p.len() >= 4) {
                let redacted = format!("{}...***", &tok[..12.min(tok.len())]);
                push(
                    &mut out,
                    "PRISM-SEC-JWT",
                    Category::Secrets,
                    Severity::Medium,
                    Confidence::High,
                    "Hardcoded JWT token detected (redacted)",
                    rel_path,
                    lineno,
                    &redacted,
                    "Never commit JWT tokens; generate short-lived tokens dynamically at runtime.",
                );
            }
        }
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn push(
    out: &mut Vec<Finding>,
    rule_id: &str,
    category: Category,
    severity: Severity,
    confidence: Confidence,
    title: &str,
    file: &str,
    line: usize,
    evidence: &str,
    remediation: &str,
) {
    out.push(Finding {
        fingerprint: fingerprint(rule_id, file, line, evidence),
        rule_id: rule_id.to_string(),
        category,
        severity,
        confidence,
        title: title.to_string(),
        file: file.to_string(),
        line,
        evidence: evidence.to_string(),
        remediation: remediation.to_string(),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn detects_sqli_weak_crypto_and_jwt_without_fp_on_parameterized_sql() {
        let bad = "\
cursor.execute(f\"SELECT * FROM users WHERE id = {uid}\")
cipher = AES.new(key, AES.MODE_ECB)
token = \"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123456\"
";
        let hits = analyze_web_sec("app.py", bad);
        let ids: HashSet<&str> = hits.iter().map(|h| h.rule_id.as_str()).collect();
        assert!(ids.contains("PRISM-SAST-SQLI"));
        assert!(ids.contains("PRISM-SAST-WEAK-CRYPTO"));
        assert!(ids.contains("PRISM-SEC-JWT"));

        let safe = "cursor.execute(\"SELECT * FROM users WHERE id = ?\", (uid,))\n";
        assert!(analyze_web_sec("safe.py", safe).is_empty());
    }
}
