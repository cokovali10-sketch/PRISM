//! Tamper-evident hash-chained audit log (ported from IronGate / BlackBoxGate).
//! Uses FNV-1a 64-bit chaining so any edit, deletion, or reordering breaks verification.

use crate::json_escape;

/// Single immutable record inside an [`AuditChain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub index: usize,
    pub timestamp_ms: u128,
    pub action: String,
    pub target: String,
    pub prev_hash: String,
    pub hash: String,
}

/// Append-only tamper-evident audit chain.
#[derive(Debug, Clone, Default)]
pub struct AuditChain {
    entries: Vec<AuditEntry>,
}

impl AuditChain {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn append(&mut self, action: &str, target: &str) -> &AuditEntry {
        let index = self.entries.len();
        let timestamp_ms = crate::now_unix_ms();
        let prev_hash = self
            .entries
            .last()
            .map(|e| e.hash.clone())
            .unwrap_or_else(|| "0000000000000000".to_string());
        let hash = compute_entry_hash(index, timestamp_ms, action, target, &prev_hash);
        self.entries.push(AuditEntry {
            index,
            timestamp_ms,
            action: action.to_string(),
            target: target.to_string(),
            prev_hash,
            hash,
        });
        self.entries.last().expect("entry just pushed")
    }

    /// Verify every hash link from genesis; returns `Err(bad_index)` on tampering.
    pub fn verify_chain(&self) -> Result<(), usize> {
        let mut expected_prev = "0000000000000000".to_string();
        for (i, e) in self.entries.iter().enumerate() {
            if e.index != i || e.prev_hash != expected_prev {
                return Err(i);
            }
            let recomputed =
                compute_entry_hash(e.index, e.timestamp_ms, &e.action, &e.target, &e.prev_hash);
            if recomputed != e.hash {
                return Err(i);
            }
            expected_prev = e.hash.clone();
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn to_json(&self) -> String {
        let items: Vec<String> = self
            .entries
            .iter()
            .map(|e| {
                format!(
                    "{{\"index\":{},\"ts\":{},\"action\":\"{}\",\"target\":\"{}\",\"prev\":\"{}\",\"hash\":\"{}\"}}",
                    e.index,
                    e.timestamp_ms,
                    json_escape(&e.action),
                    json_escape(&e.target),
                    e.prev_hash,
                    e.hash
                )
            })
            .collect();
        format!("[{}]", items.join(","))
    }
}

fn compute_entry_hash(
    index: usize,
    ts: u128,
    action: &str,
    target: &str,
    prev_hash: &str,
) -> String {
    let raw = format!("{}|{}|{}|{}|{}", index, ts, action, target, prev_hash);
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in raw.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{:016x}", h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_verifies_intact_and_catches_tampering() {
        let mut chain = AuditChain::new();
        chain.append("scan", "src/");
        chain.append("c-audit", "kernel.c");
        assert!(chain.verify_chain().is_ok());

        chain.entries[0].target = "tampered/".to_string();
        assert_eq!(chain.verify_chain(), Err(0));
    }
}
