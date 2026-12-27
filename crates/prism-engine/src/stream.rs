//! Out-of-core chunked streaming scanner for arbitrarily large files.
//!
//! Reads files in fixed-size windows (`chunk_bytes`, default 256 KiB) with a
//! configurable overlap (`overlap_bytes`, default 4 KiB) so findings crossing
//! buffer boundaries are not lost while RAM stays strictly bounded.

use prism_analyzers::analyze_file;
use prism_core::{Category, Finding};
use std::collections::{HashSet, HashSet as SeenSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// Result of streaming a single file with bounded memory.
#[derive(Debug, Clone)]
pub struct StreamScanResult {
    pub bytes_processed: u64,
    pub chunks_processed: usize,
    pub shannon_entropy: f64,
    pub findings: Vec<Finding>,
}

/// Stream-scan `path` with fixed `chunk_bytes` windows and `overlap_bytes` carry-over.
///
/// Always computes exact byte-level Shannon entropy across the entire file (bounded
/// by `max_bytes`), and runs UTF-8 text analyzers on each window with deduplication.
pub fn stream_scan_file(
    path: &Path,
    display_name: &str,
    categories: &HashSet<Category>,
    chunk_bytes: usize,
    overlap_bytes: usize,
    max_bytes: u64,
) -> Result<StreamScanResult, std::io::Error> {
    let chunk_size = chunk_bytes.max(1024);
    let overlap = overlap_bytes.min(chunk_size / 2);

    let mut f = File::open(path)?;
    let mut read_buf = vec![0u8; chunk_size];
    let mut carry: Vec<u8> = Vec::with_capacity(overlap);
    let mut histogram = [0u64; 256];
    let mut bytes_processed: u64 = 0;
    let mut chunks_processed: usize = 0;
    let mut seen_fp: SeenSet<String> = SeenSet::new();
    let mut findings: Vec<Finding> = Vec::new();
    let mut line_offset: usize = 0;

    loop {
        if bytes_processed >= max_bytes {
            break;
        }
        let remain = (max_bytes - bytes_processed) as usize;
        let to_read = remain.min(read_buf.len());
        let n = f.read(&mut read_buf[..to_read])?;
        if n == 0 {
            break;
        }
        let fresh = &read_buf[..n];
        for &b in fresh {
            histogram[b as usize] += 1;
        }
        bytes_processed += n as u64;
        chunks_processed += 1;

        let mut window = Vec::with_capacity(carry.len() + fresh.len());
        window.extend_from_slice(&carry);
        window.extend_from_slice(fresh);

        // Lossy UTF-8 scan lets huge log/mixed files still be audited without aborting.
        let text = String::from_utf8_lossy(&window);
        let carry_lines = carry.iter().filter(|&&b| b == b'\n').count();
        let base_line = line_offset.saturating_sub(carry_lines);
        for mut finding in analyze_file(display_name, &text, categories) {
            if finding.line > 0 {
                finding.line += base_line;
            }
            if seen_fp.insert(finding.fingerprint.clone()) {
                findings.push(finding);
            }
        }

        line_offset += fresh.iter().filter(|&&b| b == b'\n').count();
        carry.clear();
        if overlap > 0 {
            let start = window.len().saturating_sub(overlap);
            carry.extend_from_slice(&window[start..]);
        }
    }

    let shannon_entropy = entropy_from_histogram(&histogram, bytes_processed);
    Ok(StreamScanResult {
        bytes_processed,
        chunks_processed,
        shannon_entropy,
        findings,
    })
}

fn entropy_from_histogram(hist: &[u64; 256], total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let total_f = total as f64;
    let mut h = 0.0;
    for &c in hist {
        if c > 0 {
            let p = (c as f64) / total_f;
            h -= p * p.log2();
        }
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use prism_core::now_unix_ms;
    use std::fs;

    #[test]
    fn streaming_scanner_finds_secret_spanning_chunk_boundary() {
        let dir = std::env::temp_dir().join(format!("prism_stream_{}", now_unix_ms()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("big.log");

        // Place an AWS-like key right across the 1024-byte chunk boundary.
        let mut data = "a".repeat(1018);
        data.push_str("\nkey = \"AKIA");
        data.push_str("9B8C7D6E5F4A3B2C\"\n");
        data.push_str(&"b".repeat(1500));
        fs::write(&file, &data).unwrap();

        let cats: HashSet<Category> = [Category::Secrets].into_iter().collect();
        let res = stream_scan_file(&file, "big.log", &cats, 1024, 128, 1024 * 1024).unwrap();
        assert!(res.chunks_processed >= 3);
        assert_eq!(res.bytes_processed, data.len() as u64);
        assert!(res.shannon_entropy > 0.0);
        assert!(
            res.findings
                .iter()
                .any(|f| f.rule_id.contains("AWS") || f.rule_id.contains("SECRET")),
            "expected secret spanning chunk boundary, got {:?}",
            res.findings.iter().map(|f| &f.rule_id).collect::<Vec<_>>()
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
