//! Plugin manifest model and strict least-privilege permission validator.

use prism_core_escape_compat::json_escape_str;

const ALLOWED_PERMISSIONS: &[&str] = &[
    "read:workspace",
    "read:logs",
    "read:env-names",
    "read:storage-meta",
    "read:binary-header",
];

/// Declarative manifest required for any PRISM analyzer plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginManifest {
    pub name: String,
    pub version: String,
    pub description: String,
    pub supported_platforms: Vec<String>,
    pub required_permissions: Vec<String>,
    pub capabilities: Vec<String>,
}

/// Validation result listing errors without panicking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationReport {
    pub valid: bool,
    pub errors: Vec<String>,
}

impl PluginManifest {
    /// Validate required fields, basic semver format, and least-privilege permissions.
    pub fn validate(&self) -> ValidationReport {
        let mut errors = Vec::new();
        if self.name.trim().is_empty() {
            errors.push("plugin name must not be empty".to_string());
        }
        let parts: Vec<&str> = self.version.split('.').collect();
        if parts.len() != 3 || parts.iter().any(|p| p.parse::<u32>().is_err()) {
            errors.push(format!("invalid semver version: '{}'", self.version));
        }
        if self.description.trim().is_empty() {
            errors.push("plugin description must not be empty".to_string());
        }
        for perm in &self.required_permissions {
            if !ALLOWED_PERMISSIONS.contains(&perm.as_str()) {
                errors.push(format!("disallowed or privileged permission: '{}'", perm));
            }
        }
        if self.capabilities.is_empty() {
            errors.push("plugin must declare at least one capability".to_string());
        }
        ValidationReport {
            valid: errors.is_empty(),
            errors,
        }
    }

    pub fn to_json(&self) -> String {
        let caps: Vec<String> = self
            .capabilities
            .iter()
            .map(|c| format!("\"{}\"", json_escape_str(c)))
            .collect();
        format!(
            "{{\"name\":\"{}\",\"version\":\"{}\",\"description\":\"{}\",\"capabilities\":[{}]}}",
            json_escape_str(&self.name),
            json_escape_str(&self.version),
            json_escape_str(&self.description),
            caps.join(","),
        )
    }
}

mod prism_core_escape_compat {
    pub fn json_escape_str(input: &str) -> String {
        crate::json_escape(input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_safe_manifest_and_rejects_privileged_permission() {
        let ok = PluginManifest {
            name: "sample-lint".into(),
            version: "1.2.3".into(),
            description: "Checks naming style".into(),
            supported_platforms: vec!["windows".into(), "linux".into()],
            required_permissions: vec!["read:workspace".into()],
            capabilities: vec!["lint".into()],
        };
        assert!(ok.validate().valid);

        let bad = PluginManifest {
            version: "latest".into(),
            required_permissions: vec!["exec:shell".into()],
            ..ok
        };
        let rep = bad.validate();
        assert!(!rep.valid);
        assert!(rep.errors.iter().any(|e| e.contains("semver")));
        assert!(rep.errors.iter().any(|e| e.contains("exec:shell")));
    }
}
