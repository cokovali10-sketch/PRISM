//! Single-pass Aho-Corasick multi-provider secret scanner (zero external dependencies).
//!
//! Uses PRISM's built-in `aho_corasick::AhoCorasick` automaton to detect 30+ high-signal
//! credential prefixes in one linear pass with word-boundary checks, length checks,
//! doc-placeholder exclusion, and redacted evidence.

use crate::aho_corasick::AhoCorasick;
use prism_core::{fingerprint, Category, Confidence, Finding, Severity};
use std::sync::OnceLock;

#[derive(Clone, Copy)]
struct SecretRule {
    prefix: &'static str,
    rule_id: &'static str,
    title: &'static str,
    min_len: usize,
    require_alnum_mix: bool,
}

const RULES: &[SecretRule] = &[
    SecretRule {
        prefix: "ghp_",
        rule_id: "PRISM-SEC-GH",
        title: "GitHub personal access token",
        min_len: 20,
        require_alnum_mix: false,
    },
    SecretRule {
        prefix: "gho_",
        rule_id: "PRISM-SEC-GH-OAUTH",
        title: "GitHub OAuth access token",
        min_len: 20,
        require_alnum_mix: false,
    },
    SecretRule {
        prefix: "ghs_",
        rule_id: "PRISM-SEC-GH-APP",
        title: "GitHub App installation token",
        min_len: 20,
        require_alnum_mix: false,
    },
    SecretRule {
        prefix: "github_pat_",
        rule_id: "PRISM-SEC-GH-PAT",
        title: "GitHub fine-grained token",
        min_len: 30,
        require_alnum_mix: false,
    },
    SecretRule {
        prefix: "glpat-",
        rule_id: "PRISM-SEC-GITLAB",
        title: "GitLab personal access token",
        min_len: 24,
        require_alnum_mix: false,
    },
    SecretRule {
        prefix: "sk-ant-",
        rule_id: "PRISM-SEC-ANTHROPIC",
        title: "Anthropic API key",
        min_len: 20,
        require_alnum_mix: false,
    },
    SecretRule {
        prefix: "sk_live_",
        rule_id: "PRISM-SEC-STRIPE",
        title: "Stripe live secret key",
        min_len: 20,
        require_alnum_mix: false,
    },
    SecretRule {
        prefix: "rk_live_",
        rule_id: "PRISM-SEC-STRIPE-RK",
        title: "Stripe live restricted key",
        min_len: 20,
        require_alnum_mix: false,
    },
    SecretRule {
        prefix: "sk-",
        rule_id: "PRISM-SEC-OPENAI",
        title: "OpenAI-style secret key",
        min_len: 24,
        require_alnum_mix: true,
    },
    SecretRule {
        prefix: "AKIA",
        rule_id: "PRISM-SEC-AWS",
        title: "AWS access key ID",
        min_len: 20,
        require_alnum_mix: false,
    },
    SecretRule {
        prefix: "ASIA",
        rule_id: "PRISM-SEC-AWS-STS",
        title: "AWS temporary STS access key ID",
        min_len: 20,
        require_alnum_mix: false,
    },
    SecretRule {
        prefix: "AIza",
        rule_id: "PRISM-SEC-GOOGLE",
        title: "Google API key",
        min_len: 35,
        require_alnum_mix: false,
    },
    SecretRule {
        prefix: "xoxb-",
        rule_id: "PRISM-SEC-SLACK",
        title: "Slack bot token",
        min_len: 20,
        require_alnum_mix: false,
    },
    SecretRule {
        prefix: "xoxp-",
        rule_id: "PRISM-SEC-SLACK-USER",
        title: "Slack user token",
        min_len: 20,
        require_alnum_mix: false,
    },
    SecretRule {
        prefix: "hf_",
        rule_id: "PRISM-SEC-HF",
        title: "HuggingFace access token",
        min_len: 24,
        require_alnum_mix: true,
    },
    SecretRule {
        prefix: "npm_",
        rule_id: "PRISM-SEC-NPM",
        title: "npm access token",
        min_len: 24,
        require_alnum_mix: true,
    },
    SecretRule {
        prefix: "pypi-",
        rule_id: "PRISM-SEC-PYPI",
        title: "PyPI API token",
        min_len: 30,
        require_alnum_mix: false,
    },
    SecretRule {
        prefix: "SG.",
        rule_id: "PRISM-SEC-SENDGRID",
        title: "SendGrid API key",
        min_len: 30,
        require_alnum_mix: false,
    },
    SecretRule {
        prefix: "dckr_pat_",
        rule_id: "PRISM-SEC-DOCKER",
        title: "Docker personal access token",
        min_len: 24,
        require_alnum_mix: false,
    },
    SecretRule {
        prefix: "dop_v1_",
        rule_id: "PRISM-SEC-DO",
        title: "DigitalOcean personal access token",
        min_len: 30,
        require_alnum_mix: false,
    },
    SecretRule {
        prefix: "lin_api_",
        rule_id: "PRISM-SEC-LINEAR",
        title: "Linear API key",
        min_len: 30,
        require_alnum_mix: false,
    },
    SecretRule {
        prefix: "sbp_",
        rule_id: "PRISM-SEC-SUPABASE",
        title: "Supabase personal access token",
        min_len: 24,
        require_alnum_mix: false,
    },
    SecretRule {
        prefix: "pscale_tkn_",
        rule_id: "PRISM-SEC-PSCALE",
        title: "PlanetScale service token",
        min_len: 24,
        require_alnum_mix: false,
    },
    SecretRule {
        prefix: "dp.pt.",
        rule_id: "PRISM-SEC-DOPPLER",
        title: "Doppler service token",
        min_len: 24,
        require_alnum_mix: false,
    },
    SecretRule {
        prefix: "hvs.",
        rule_id: "PRISM-SEC-VAULT",
        title: "HashiCorp Vault token",
        min_len: 20,
        require_alnum_mix: true,
    },
    SecretRule {
        prefix: "shpat_",
        rule_id: "PRISM-SEC-SHOPIFY",
        title: "Shopify Admin API access token",
        min_len: 24,
        require_alnum_mix: false,
    },
    SecretRule {
        prefix: "sq0csp-",
        rule_id: "PRISM-SEC-SQUARE",
        title: "Square OAuth secret",
        min_len: 28,
        require_alnum_mix: false,
    },
];

fn automaton() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        let patterns: Vec<&str> = RULES.iter().map(|r| r.prefix).collect();
        AhoCorasick::new(&patterns)
    })
}

/// Scan a single line using a lazily compiled single-pass Aho-Corasick automaton.
pub fn scan_line_secrets(file: &str, line_no: usize, line: &str) -> Vec<Finding> {
    let matches = automaton().find_all(line);
    if matches.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::new();
    for m in matches {
        let rule = RULES[m.pattern_idx];
        let start = m.start;
        // Require a word boundary before the token prefix.
        let prev_char = line[..start].chars().next_back();
        if prev_char.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let tok_len = line[start..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            .map(char::len_utf8)
            .sum::<usize>();
        if tok_len < rule.min_len {
            continue;
        }
        let tok = &line[start..start + tok_len];
        if rule.rule_id == "PRISM-SEC-AWS" && tok.eq_ignore_ascii_case("AKIAIOSFODNN7EXAMPLE") {
            continue;
        }
        if rule.require_alnum_mix
            && (!tok.bytes().any(|b| b.is_ascii_digit())
                || !tok.bytes().any(|b| b.is_ascii_alphabetic()))
        {
            continue;
        }
        let preview = format!("{}***{}", rule.prefix, &tok[tok.len().saturating_sub(4)..]);
        out.push(Finding {
            fingerprint: fingerprint(rule.rule_id, file, line_no, &preview),
            rule_id: rule.rule_id.to_string(),
            category: Category::Secrets,
            severity: Severity::Critical,
            confidence: Confidence::High,
            title: rule.title.to_string(),
            file: file.to_string(),
            line: line_no,
            evidence: preview,
            remediation: "Revoke immediately and move credential to environment variables or a secret manager.".to_string(),
        });
        // One finding per line keeps output concise.
        break;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_new_provider_tokens_and_skips_placeholders() {
        let gl = "GITLAB_TOKEN=glpat-1234567890abcdefghijklmn";
        assert_eq!(
            scan_line_secrets("a.env", 1, gl)[0].rule_id,
            "PRISM-SEC-GITLAB"
        );

        let hf = "HF_TOKEN=hf_AbCdEf1234567890GhIjKlMn";
        assert_eq!(scan_line_secrets("b.env", 2, hf)[0].rule_id, "PRISM-SEC-HF");

        let sb = "SB_TOK=sbp_1234567890abcdef1234567890";
        assert_eq!(
            scan_line_secrets("c.env", 3, sb)[0].rule_id,
            "PRISM-SEC-SUPABASE"
        );

        let ex = "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE";
        assert!(scan_line_secrets("docs.md", 1, ex).is_empty());

        let word = "dask-1234567890123456789012345";
        assert!(scan_line_secrets("x.py", 1, word).is_empty());
    }
}
