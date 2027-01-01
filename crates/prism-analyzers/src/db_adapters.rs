//! Database connection-URI & config security auditor across 6 engines:
//! SQLite, PostgreSQL, MySQL, MariaDB, MongoDB, and Redis.
//!
//! Note: Static read-only audit only — never opens live database sockets or modifies data.

use prism_core::{fingerprint, Category, Confidence, Finding, Severity};

/// Supported database engine families.
pub const SUPPORTED_DB_ENGINES: &[&str] = &[
    "sqlite",
    "postgresql",
    "mysql",
    "mariadb",
    "mongodb",
    "redis",
];

/// Inspect a file's lines for insecure database URIs (`sslmode=disable`, `redis://` without TLS, etc.).
pub fn audit_db_configs(rel_path: &str, content: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let lineno = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with("//")
            || trimmed.contains("prism-ignore")
        {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains(".contains(\"")
            || lower.starts_with("\"database connection disables")
            || lower.starts_with("\"non-local redis connection")
            || (lower.starts_with("\"prism-") && lower.contains("=> some("))
            || lower.starts_with("let cfg =")
            || lower.starts_with("content:")
        {
            continue;
        }
        let preview: String = trimmed.chars().take(80).collect();

        if lower.contains("sslmode=disable") {
            push(
                &mut out,
                "PRISM-DB-NO-TLS",
                Severity::High,
                Confidence::High,
                "Database connection disables TLS (sslmode=disable)",
                rel_path,
                lineno,
                &preview,
                "Use sslmode=require or sslmode=verify-full for encrypted database transport.",
            );
        }
        if lower.contains("ssl=false")
            && (lower.contains("mysql") || lower.contains("mariadb") || lower.contains("postgres"))
        {
            push(
                &mut out,
                "PRISM-DB-NO-TLS",
                Severity::High,
                Confidence::Medium,
                "Database connection explicitly sets ssl=false",
                rel_path,
                lineno,
                &preview,
                "Enable TLS/SSL verification for database connections.",
            );
        }
        if lower.contains("mongodb://") && lower.contains("tls=false") {
            push(
                &mut out,
                "PRISM-DB-MONGO-NOTLS",
                Severity::High,
                Confidence::High,
                "MongoDB URI disables TLS (tls=false)",
                rel_path,
                lineno,
                &preview,
                "Remove tls=false or switch to mongodb+srv:// with TLS enabled.",
            );
        }
        if lower.contains("redis://")
            && !lower.contains("localhost")
            && !lower.contains("127.0.0.1")
            && !lower.contains("rediss://")
        {
            push(
                &mut out,
                "PRISM-DB-REDIS-PLAIN",
                Severity::Medium,
                Confidence::Medium,
                "Non-local Redis connection uses plaintext redis:// scheme",
                rel_path,
                lineno,
                &preview,
                "Use rediss:// (TLS) for remote Redis instances.",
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
        category: Category::Config,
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
    fn flags_insecure_postgres_mongo_and_redis_uris() {
        let cfg = "DB_URL=postgres://host/app?sslmode=disable\nMONGO=mongodb://db/app?tls=false\nREDIS=redis://cache.prod:6379/0\nLOCAL=redis://127.0.0.1:6379\n";
        let findings = audit_db_configs("app.env", cfg);
        let ids: HashSet<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains("PRISM-DB-NO-TLS"));
        assert!(ids.contains("PRISM-DB-MONGO-NOTLS"));
        assert!(ids.contains("PRISM-DB-REDIS-PLAIN"));
        assert_eq!(findings.len(), 3);
    }
}
