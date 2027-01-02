//! Static detector for SSH/PuTTY private keys, AWS credential files, and Kubernetes kubeconfig secrets.

use prism_core::{fingerprint, Category, Confidence, Finding, Severity};

/// Inspect config or key files for embedded SSH, PuTTY, AWS, or kubeconfig credentials (redacted).
pub fn analyze_credentials_configs(rel_path: &str, content: &str) -> Vec<Finding> {
    let lower_path = rel_path.replace('\\', "/").to_ascii_lowercase();
    let file_name = lower_path.rsplit('/').next().unwrap_or(&lower_path);
    let mut out = Vec::new();

    if file_name.ends_with(".rs") || file_name.ends_with(".md") || file_name.ends_with(".txt") {
        return out;
    }

    let is_kubeconfig = file_name.contains("kubeconfig") || content.contains("kind: Config");

    for (idx, line) in content.lines().enumerate() {
        let lineno = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.contains("prism-ignore") {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();

        if trimmed.contains("BEGIN OPENSSH PRIVATE KEY") {
            push(
                &mut out,
                "PRISM-SEC-OPENSSH",
                Severity::Critical,
                "Embedded OpenSSH private key",
                rel_path,
                lineno,
                "OPENSSH private key header (redacted)",
                "Remove private key from repository and rotate the SSH keypair immediately.",
            );
        } else if trimmed.starts_with("PuTTY-User-Key-File-") {
            push(
                &mut out,
                "PRISM-SEC-PUTTY",
                Severity::Critical,
                "PuTTY private key (.ppk) detected",
                rel_path,
                lineno,
                "PuTTY-User-Key-File-***",
                "Remove .ppk private key from workspace and rotate credentials.",
            );
        } else if lower.starts_with("aws_secret_access_key")
            && lower.contains('=')
            && !lower.contains("example")
        {
            push(
                &mut out,
                "PRISM-SEC-AWS-FILE",
                Severity::Critical,
                "AWS secret access key assignment detected (redacted)",
                rel_path,
                lineno,
                "aws_secret_access_key = ***",
                "Use IAM roles, AWS SSO, or environment variables instead of stored secret keys.",
            );
        } else if is_kubeconfig
            && (lower.starts_with("client-key-data:") || lower.starts_with("token:"))
        {
            push(
                &mut out,
                "PRISM-SEC-KUBECONFIG",
                Severity::High,
                "Kubernetes kubeconfig contains embedded key or bearer token (redacted)",
                rel_path,
                lineno,
                "kubeconfig credential = ***",
                "Never commit kubeconfig files containing client-key-data or bearer tokens.",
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
    title: &str,
    file: &str,
    line: usize,
    evidence: &str,
    remediation: &str,
) {
    out.push(Finding {
        fingerprint: fingerprint(rule_id, file, line, evidence),
        rule_id: rule_id.to_string(),
        category: Category::Secrets,
        severity,
        confidence: Confidence::High,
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
    fn detects_openssh_putty_aws_and_kubeconfig_secrets() {
        let ssh = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk=\n";
        let ppk = "PuTTY-User-Key-File-3: ssh-rsa\n";
        let aws = "[default]\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCY\n";
        let kube = "apiVersion: v1\nkind: Config\nusers:\n- user:\n    client-key-data: LS0tLS1\n";

        let mut ids = HashSet::new();
        for f in analyze_credentials_configs("id_ed25519", ssh)
            .into_iter()
            .chain(analyze_credentials_configs("server.ppk", ppk))
            .chain(analyze_credentials_configs("credentials", aws))
            .chain(analyze_credentials_configs("kubeconfig.yaml", kube))
        {
            ids.insert(f.rule_id);
        }
        assert!(ids.contains("PRISM-SEC-OPENSSH"));
        assert!(ids.contains("PRISM-SEC-PUTTY"));
        assert!(ids.contains("PRISM-SEC-AWS-FILE"));
        assert!(ids.contains("PRISM-SEC-KUBECONFIG"));

        assert!(analyze_credentials_configs("README.md", ssh).is_empty());
    }
}
