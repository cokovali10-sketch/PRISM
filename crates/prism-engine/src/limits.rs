//! Centralized filesystem traversal policy and resource limits for PRISM.

/// Controls whether directory walkers follow symbolic links.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SymlinkPolicy {
    /// Never follow symbolic links (safe default; prevents cycles and root escape).
    #[default]
    NeverFollow,
    /// Follow symbolic links only when canonical target stays within the scan root.
    FollowWithinRoot,
    /// Follow all symbolic links (explicit opt-in only; cycle guard still required).
    FollowAll,
}

/// Centralized safety bounds applied to scanning runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceLimits {
    pub max_file_size: u64,
    pub max_total_bytes: u64,
    pub max_files: usize,
    pub max_depth: usize,
    pub max_memory_bytes: u64,
    pub max_scan_duration_ms: u64,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_file_size: 2 * 1024 * 1024,      // 2 MiB per file
            max_total_bytes: 512 * 1024 * 1024,  // 512 MiB per scan
            max_files: 100_000,                  // 100k files max
            max_depth: 64,                       // prevent pathological nesting
            max_memory_bytes: 256 * 1024 * 1024, // 256 MiB advisory budget
            max_scan_duration_ms: 120_000,       // 2 min default deadline
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_safe_and_never_follow_symlinks() {
        assert_eq!(SymlinkPolicy::default(), SymlinkPolicy::NeverFollow);
        let lim = ResourceLimits::default();
        assert_eq!(lim.max_file_size, 2 * 1024 * 1024);
        assert!(lim.max_depth > 0 && lim.max_files > 0);
    }
}
