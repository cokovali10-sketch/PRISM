//! Log Intelligence engine connecting `prism-math` (`FFT`, `Z-score`, `CUSUM`, `Shannon entropy`)
//! to real `.log` / `.jsonl` / `.txt` files.

use prism_core::json_escape;
use prism_math::{cusum_detect, fft_magnitudes, shannon_entropy, zscore_anomalies};
use std::fs;
use std::path::Path;

/// Signal-processing report for a log file bucketed into windows.
#[derive(Debug, Clone)]
pub struct LogAnalysisReport {
    pub file: String,
    pub total_lines: usize,
    pub error_lines: usize,
    pub warn_lines: usize,
    pub bucket_size: usize,
    pub error_series: Vec<f64>,
    pub zscore_spikes: Vec<usize>,
    pub cusum_shifts: Vec<usize>,
    pub dominant_fft_bin: Option<usize>,
    pub dominant_fft_magnitude: f64,
    pub entropy_bits: f64,
}

impl LogAnalysisReport {
    pub fn to_json(&self) -> String {
        let series = self
            .error_series
            .iter()
            .map(|v| format!("{:.0}", v))
            .collect::<Vec<_>>()
            .join(",");
        let z = self
            .zscore_spikes
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let c = self
            .cusum_shifts
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let bin = self
            .dominant_fft_bin
            .map(|b| b.to_string())
            .unwrap_or_else(|| "null".to_string());
        format!(
            "{{\"file\":\"{}\",\"total_lines\":{},\"error_lines\":{},\"warn_lines\":{},\"bucket_size\":{},\"entropy_bits\":{:.4},\"dominant_fft_bin\":{},\"dominant_fft_magnitude\":{:.4},\"zscore_spikes\":[{}],\"cusum_shifts\":[{}],\"error_series\":[{}]}}",
            json_escape(&self.file),
            self.total_lines,
            self.error_lines,
            self.warn_lines,
            self.bucket_size,
            self.entropy_bits,
            bin,
            self.dominant_fft_magnitude,
            z,
            c,
            series,
        )
    }
}

/// Read and analyze a log file on disk.
pub fn analyze_log_file(path: &Path) -> Result<LogAnalysisReport, String> {
    let bytes =
        fs::read(path).map_err(|e| format!("failed to read log {}: {}", path.display(), e))?;
    let content = String::from_utf8_lossy(&bytes);
    Ok(analyze_log_text(&path.display().to_string(), &content))
}

/// Analyze raw log text by bucketing error counts and applying FFT, Z-score, CUSUM, and Shannon entropy.
pub fn analyze_log_text(label: &str, content: &str) -> LogAnalysisReport {
    let lines: Vec<&str> = content.lines().collect();
    let total_lines = lines.len();
    let bucket_size = (total_lines / 16).clamp(1, 50);

    let mut error_lines = 0usize;
    let mut warn_lines = 0usize;
    let mut error_series = Vec::new();
    let mut bucket_errors = 0usize;

    for (idx, line) in lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        let is_err = lower.contains("error")
            || lower.contains("fatal")
            || lower.contains("panic")
            || lower.contains("exception")
            || lower.contains("critical");
        let is_warn = lower.contains("warn");
        if is_err {
            error_lines += 1;
            bucket_errors += 1;
        }
        if is_warn {
            warn_lines += 1;
        }
        if (idx + 1).is_multiple_of(bucket_size) || idx + 1 == total_lines {
            error_series.push(bucket_errors as f64);
            bucket_errors = 0;
        }
    }

    let zscore_spikes = zscore_anomalies(&error_series, 2.0);
    let mean = if error_series.is_empty() {
        0.0
    } else {
        error_series.iter().sum::<f64>() / error_series.len() as f64
    };
    let cusum_shifts = cusum_detect(&error_series, mean, 0.5, (mean * 2.0).max(2.0));

    let fft = fft_magnitudes(&error_series);
    let mut dominant_fft_bin = None;
    let mut dominant_fft_magnitude = 0.0f64;
    if fft.len() > 1 {
        for (bin, &mag) in fft.iter().enumerate().skip(1) {
            if mag > dominant_fft_magnitude {
                dominant_fft_magnitude = mag;
                dominant_fft_bin = Some(bin);
            }
        }
    }

    LogAnalysisReport {
        file: label.to_string(),
        total_lines,
        error_lines,
        warn_lines,
        bucket_size,
        error_series,
        zscore_spikes,
        cusum_shifts,
        dominant_fft_bin,
        dominant_fft_magnitude,
        entropy_bits: shannon_entropy(content.as_bytes()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_error_spike_in_log_series() {
        let mut lines = vec!["INFO ok"; 12];
        lines.extend(std::iter::repeat_n("ERROR boom", 4));
        let log = lines.join("\n");
        let rep = analyze_log_text("app.log", &log);
        assert_eq!(rep.total_lines, 16);
        assert_eq!(rep.error_lines, 4);
        assert!(!rep.error_series.is_empty());
        assert!(rep.entropy_bits > 0.0);
        assert!(rep.to_json().contains("app.log"));
    }
}
