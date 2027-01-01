//! Container, Kubernetes, Terraform, and GitHub Actions IaC security analyzers.

use prism_core::{fingerprint, Category, Confidence, Finding, Severity};

/// Analyze IaC/CI files based on normalized path (`rel_path`).
pub fn analyze_iac(rel_path: &str, content: &str) -> Vec<Finding> {
    let lower_path = rel_path.replace('\\', "/").to_ascii_lowercase();
    let file_name = lower_path.rsplit('/').next().unwrap_or(&lower_path);
    let mut out = Vec::new();

    let is_k8s = (file_name.ends_with(".yaml") || file_name.ends_with(".yml"))
        && (content.contains("apiVersion:") && content.contains("kind:"));
    let is_tf = file_name.ends_with(".tf");
    let is_gha = lower_path.contains(".github/workflows/")
        && (file_name.ends_with(".yaml") || file_name.ends_with(".yml"));
    let is_compose = file_name.contains("docker-compose")
        || file_name == "compose.yml"
        || file_name == "compose.yaml";

    for (idx, line) in content.lines().enumerate() {
        let lineno = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.contains("prism-ignore") {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let preview: String = trimmed.chars().take(80).collect();

        if is_compose {
            if lower.contains("docker.sock") {
                push(
                    &mut out,
                    "PRISM-DOCKER-SOCK",
                    Severity::Critical,
                    Confidence::High,
                    "Docker Compose mounts host docker.sock (container escape risk)",
                    rel_path,
                    lineno,
                    &preview,
                    "Avoid mounting /var/run/docker.sock into containers; use a restricted API proxy.",
                );
            }
            if lower.contains("network_mode:") && lower.contains("host") {
                push(
                    &mut out,
                    "PRISM-DOCKER-HOSTNET",
                    Severity::High,
                    Confidence::High,
                    "Docker Compose service uses network_mode: host",
                    rel_path,
                    lineno,
                    &preview,
                    "Use isolated bridge networks and publish only required ports.",
                );
            }
            if lower.contains("sys_admin") {
                push(
                    &mut out,
                    "PRISM-DOCKER-SYSADMIN",
                    Severity::High,
                    Confidence::High,
                    "Docker Compose grants SYS_ADMIN Linux capability",
                    rel_path,
                    lineno,
                    &preview,
                    "Remove CAP_SYS_ADMIN and grant only least-privilege capabilities.",
                );
            }
        }

        if is_k8s {
            if lower.contains("privileged:") && lower.contains("true") {
                push(
                    &mut out,
                    "PRISM-K8S-PRIV",
                    Severity::Critical,
                    Confidence::High,
                    "Kubernetes container runs in privileged mode",
                    rel_path,
                    lineno,
                    &preview,
                    "Set securityContext.privileged: false and grant only required capabilities.",
                );
            }
            if lower.contains("hostnetwork:") && lower.contains("true") {
                push(
                    &mut out,
                    "PRISM-K8S-HOSTNET",
                    Severity::High,
                    Confidence::High,
                    "Kubernetes pod uses hostNetwork: true",
                    rel_path,
                    lineno,
                    &preview,
                    "Avoid sharing the host network namespace unless strictly required.",
                );
            }
            if lower.contains("hostpid:") && lower.contains("true") {
                push(
                    &mut out,
                    "PRISM-K8S-HOSTPID",
                    Severity::High,
                    Confidence::High,
                    "Kubernetes pod uses hostPID: true",
                    rel_path,
                    lineno,
                    &preview,
                    "Remove hostPID: true to isolate container processes from the host.",
                );
            }
            if lower.contains("runasuser:") && lower.ends_with(" 0") {
                push(
                    &mut out,
                    "PRISM-K8S-ROOT",
                    Severity::High,
                    Confidence::Medium,
                    "Kubernetes container configured to run as UID 0 (root)",
                    rel_path,
                    lineno,
                    &preview,
                    "Set runAsNonRoot: true and a non-zero runAsUser.",
                );
            }
            let k8s_line = lower.strip_prefix("- ").unwrap_or(&lower);
            if k8s_line.starts_with("hostpath:") {
                push(
                    &mut out,
                    "PRISM-K8S-HOSTPATH",
                    Severity::High,
                    Confidence::High,
                    "Kubernetes pod mounts hostPath volume (host filesystem exposure)",
                    rel_path,
                    lineno,
                    &preview,
                    "Avoid hostPath mounts; use PersistentVolumeClaims or ephemeral emptyDir volumes.",
                );
            }
            if k8s_line.starts_with("image:") && k8s_line.contains(":latest") {
                push(
                    &mut out,
                    "PRISM-K8S-LATEST",
                    Severity::Medium,
                    Confidence::High,
                    "Kubernetes manifest uses mutable :latest image tag",
                    rel_path,
                    lineno,
                    &preview,
                    "Pin container images to an immutable version tag or SHA-256 digest.",
                );
            }
        }

        if is_tf {
            if lower.contains("0.0.0.0/0") && (lower.contains("cidr") || lower.contains("ingress"))
            {
                push(
                    &mut out,
                    "PRISM-TF-OPEN-CIDR",
                    Severity::High,
                    Confidence::Medium,
                    "Terraform rule allows wide-open 0.0.0.0/0 CIDR",
                    rel_path,
                    lineno,
                    &preview,
                    "Restrict CIDR blocks to the minimum required IP range.",
                );
            }
            if lower.contains("publicly_accessible") && lower.contains("true") {
                push(
                    &mut out,
                    "PRISM-TF-PUBLIC",
                    Severity::High,
                    Confidence::High,
                    "Terraform resource marked publicly_accessible = true",
                    rel_path,
                    lineno,
                    &preview,
                    "Keep databases and internal resources private behind VPC/subnets.",
                );
            }
            if lower.contains("encrypted") && lower.contains("false") {
                push(
                    &mut out,
                    "PRISM-TF-UNENC",
                    Severity::High,
                    Confidence::High,
                    "Terraform resource disables encryption at rest",
                    rel_path,
                    lineno,
                    &preview,
                    "Enable encryption (encrypted = true) with managed KMS keys.",
                );
            }
            if (lower.contains("actions") || lower.contains("action"))
                && (lower.contains("= [\"*\"]") || lower.contains("= \"*\""))
            {
                push(
                    &mut out,
                    "PRISM-TF-IAM-WILD",
                    Severity::High,
                    Confidence::Medium,
                    "Terraform IAM policy grants wildcard action (*)",
                    rel_path,
                    lineno,
                    &preview,
                    "Scope IAM actions to the minimum required service operations.",
                );
            }
        }

        if is_gha {
            if lower.contains("permissions:") && lower.contains("write-all") {
                push(
                    &mut out,
                    "PRISM-GHA-WRITEALL",
                    Severity::High,
                    Confidence::High,
                    "GitHub Actions workflow grants permissions: write-all",
                    rel_path,
                    lineno,
                    &preview,
                    "Apply least-privilege permissions (e.g. contents: read).",
                );
            }
            let gha_line = lower.strip_prefix("- ").unwrap_or(&lower);
            if gha_line.starts_with("uses:")
                && (gha_line.ends_with("@main") || gha_line.ends_with("@master"))
            {
                push(
                    &mut out,
                    "PRISM-GHA-UNPINNED",
                    Severity::Medium,
                    Confidence::High,
                    "GitHub Actions step references mutable branch (@main/@master)",
                    rel_path,
                    lineno,
                    &preview,
                    "Pin third-party actions to a full commit SHA.",
                );
            }
            if lower.contains("pull_request_target") {
                push(&mut out, "PRISM-GHA-PRTARGET", Severity::Medium, Confidence::Medium,
                    "GitHub Actions workflow uses pull_request_target trigger", rel_path, lineno, &preview,
                    "Verify untrusted fork code is never checked out or executed with repository secrets.");
            }
            if lower.contains("${{ github.event.")
                && (lower.contains("title") || lower.contains("body") || lower.contains("head_ref"))
            {
                push(
                    &mut out,
                    "PRISM-GHA-INJECT",
                    Severity::High,
                    Confidence::High,
                    "GitHub Actions interpolates untrusted event field directly in workflow",
                    rel_path,
                    lineno,
                    &preview,
                    "Pass untrusted event values via `env:` variables and quote them in shell scripts.",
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
    fn detects_k8s_terraform_and_gha_issues() {
        let k8s = "apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: true\n  volumes:\n    - hostPath:\n        path: /var/run\n  containers:\n    - image: nginx:latest\n      securityContext:\n        privileged: true\n";
        let f1 = analyze_iac("deploy/pod.yaml", k8s);
        let ids1: HashSet<&str> = f1.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids1.contains("PRISM-K8S-PRIV"));
        assert!(ids1.contains("PRISM-K8S-HOSTNET"));
        assert!(ids1.contains("PRISM-K8S-HOSTPATH"));
        assert!(ids1.contains("PRISM-K8S-LATEST"));

        let tf = "cidr_blocks = [\"0.0.0.0/0\"]\npublicly_accessible = true\nencrypted = false\nactions = [\"*\"]\n";
        let f2 = analyze_iac("infra/main.tf", tf);
        let ids2: HashSet<&str> = f2.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids2.contains("PRISM-TF-OPEN-CIDR"));
        assert!(ids2.contains("PRISM-TF-PUBLIC"));
        assert!(ids2.contains("PRISM-TF-UNENC"));
        assert!(ids2.contains("PRISM-TF-IAM-WILD"));

        let gha = "on: pull_request_target\npermissions: write-all\nsteps:\n  - uses: foo/bar@main\n  - run: echo \"${{ github.event.pull_request.title }}\"\n";
        let f3 = analyze_iac(".github/workflows/ci.yml", gha);
        let ids3: HashSet<&str> = f3.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids3.contains("PRISM-GHA-WRITEALL"));
        assert!(ids3.contains("PRISM-GHA-UNPINNED"));
        assert!(ids3.contains("PRISM-GHA-PRTARGET"));
        assert!(ids3.contains("PRISM-GHA-INJECT"));
    }
}
