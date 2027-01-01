//! Lightweight static security & `unsafe` auditor for Rust source files.
//!
//! Expects inline `#[cfg(test)]` blocks to be masked by the caller so unit tests
//! do not trigger production noise.

use prism_core::{fingerprint, Category, Confidence, Finding, Severity};

/// Audit a Rust source file for high-risk `unsafe`, `transmute`, shell invocation, and `0.0.0.0` binds.
pub fn analyze_rust_source(rel_path: &str, content: &str) -> Vec<Finding> {
    if !rel_path.to_ascii_lowercase().ends_with(".rs") {
        return Vec::new();
    }

    let mut out = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let lineno = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('*')
            || trimmed.contains("prism-ignore")
        {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains(".contains(\"")
            || lower.contains(".starts_with(\"")
            || lower.contains(".ends_with(\"")
            || lower.starts_with('"')
        {
            continue;
        }
        let preview: String = trimmed.chars().take(80).collect();

        if trimmed.contains("mem::transmute") && !trimmed.contains("\"mem::transmute\"") {
            push(
                &mut out,
                "PRISM-RUST-TRANSMUTE",
                Severity::High,
                Confidence::High,
                "Use of mem::transmute (potential undefined behavior / type confusion)",
                rel_path,
                lineno,
                &preview,
                "Prefer safe conversions (From/TryFrom, to_le_bytes/from_le_bytes) over transmute.",
            );
        }

        let spawns_shell = lower.contains("command::new(\"sh\")")
            || lower.contains("command::new(\"bash\")")
            || lower.contains("command::new(\"cmd\")")
            || lower.contains("command::new(\"cmd.exe\")");
        if spawns_shell && (lower.contains("\"-c\"") || lower.contains("\"/c\"")) {
            push(
                &mut out,
                "PRISM-RUST-SHELL",
                Severity::High,
                Confidence::Medium,
                "Rust Command invokes shell interpreter (-c / /C)",
                rel_path,
                lineno,
                &preview,
                "Invoke the target binary directly with .arg(...) instead of a shell wrapper.",
            );
        }

        if lower.contains("::bind(\"0.0.0.0:") || lower.contains(".bind(\"0.0.0.0:") {
            push(
                &mut out,
                "PRISM-RUST-BIND-ALL",
                Severity::Medium,
                Confidence::High,
                "Network listener binds to all interfaces (0.0.0.0)",
                rel_path,
                lineno,
                &preview,
                "Bind to 127.0.0.1 for local services or require authentication + TLS for public binds.",
            );
        }

        if trimmed.starts_with("unsafe {")
            || trimmed.contains(" unsafe {")
            || trimmed.starts_with("unsafe fn ")
            || trimmed.starts_with("pub unsafe fn ")
        {
            push(
                &mut out,
                "PRISM-RUST-UNSAFE",
                Severity::Info,
                Confidence::High,
                "Rust unsafe block or function present (audit memory/UB invariants)",
                rel_path,
                lineno,
                &preview,
                "Document safety invariants with a `// SAFETY:` comment and minimize unsafe scope.",
            );
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn push(
    out: &mut Vec<Finding>,
    rule_id: &str,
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
        category: Category::Sast,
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
    fn flags_rust_transmute_shell_bind_and_unsafe_without_comment_noise() {
        let src = "\
// unsafe { mem::transmute::<u32, f32>(x); }
fn demo(x: u32) -> f32 {
    let y = unsafe { std::mem::transmute::<u32, f32>(x) };
    let _ = std::process::Command::new(\"sh\").args([\"-c\", \"echo hi\"]);
    let _ = std::net::TcpListener::bind(\"0.0.0.0:8080\");
    y
}
";
        let hits = analyze_rust_source("src/main.rs", src);
        let ids: HashSet<&str> = hits.iter().map(|h| h.rule_id.as_str()).collect();
        assert!(ids.contains("PRISM-RUST-TRANSMUTE"));
        assert!(ids.contains("PRISM-RUST-UNSAFE"));
        assert!(ids.contains("PRISM-RUST-SHELL"));
        assert!(ids.contains("PRISM-RUST-BIND-ALL"));
        assert!(hits.iter().all(|h| h.line != 1));
    }

    #[test]
    fn ignores_safe_rust_and_non_rust_files() {
        let safe = "fn add(a: i32, b: i32) -> i32 { a + b }\n";
        assert!(analyze_rust_source("src/math.rs", safe).is_empty());
        assert!(analyze_rust_source("notes.md", "unsafe { mem::transmute }").is_empty());
    }
}
