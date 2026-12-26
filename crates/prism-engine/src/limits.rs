//! Centralized filesystem traversal policy, cancellation, and resource governance for PRISM.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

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

/// Cooperative cancellation token shared across scanner workers.
#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }
}

/// Reason a scan stopped early due to resource governance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitViolation {
    Cancelled,
    MaxFiles,
    MaxDepth,
    MaxDuration,
}

/// Live budget tracker enforced during directory collection and scanning.
#[derive(Debug, Clone)]
pub struct ScanBudget {
    pub limits: ResourceLimits,
    pub started_at: Instant,
    pub files_seen: usize,
    pub token: CancellationToken,
}

impl ScanBudget {
    pub fn new(limits: ResourceLimits) -> Self {
        Self {
            limits,
            started_at: Instant::now(),
            files_seen: 0,
            token: CancellationToken::new(),
        }
    }

    /// Check whether scanning may proceed at `depth`.
    pub fn check_before_entry(&self, depth: usize) -> Result<(), LimitViolation> {
        if self.token.is_cancelled() {
            return Err(LimitViolation::Cancelled);
        }
        if depth > self.limits.max_depth {
            return Err(LimitViolation::MaxDepth);
        }
        if self.files_seen >= self.limits.max_files {
            return Err(LimitViolation::MaxFiles);
        }
        if self.started_at.elapsed().as_millis() as u64 > self.limits.max_scan_duration_ms {
            return Err(LimitViolation::MaxDuration);
        }
        Ok(())
    }

    pub fn record_file(&mut self) {
        self.files_seen = self.files_seen.saturating_add(1);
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

    #[test]
    fn scan_budget_enforces_max_files_max_depth_and_cancellation() {
        let lim = ResourceLimits {
            max_files: 2,
            max_depth: 1,
            ..ResourceLimits::default()
        };
        let mut b = ScanBudget::new(lim);
        assert!(b.check_before_entry(0).is_ok());
        assert_eq!(b.check_before_entry(2), Err(LimitViolation::MaxDepth));
        b.record_file();
        b.record_file();
        assert_eq!(b.check_before_entry(0), Err(LimitViolation::MaxFiles));
        b.token.cancel();
        assert_eq!(b.check_before_entry(0), Err(LimitViolation::Cancelled));
    }
}
