//! Zero-dependency read-only archive inspector (`.zip`, `.tar`).
//!
//! Inspects archive metadata and `STORE` / raw TAR entries directly in memory
//! **without extracting anything to disk**. Explicitly tracks analysis completeness
//! per entry via [`CompletenessStatus`] so compressed `DEFLATE` streams are never
//! misrepresented as fully scanned.

use prism_analyzers::analyze_file;
use prism_core::{Category, Finding};
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;

const MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ENTRIES: usize = 10_000;
const MAX_ENTRY_SCAN_BYTES: usize = 512 * 1024;
const ZIP_BOMB_RATIO: u64 = 100;

/// Honest per-entry inspection completeness classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletenessStatus {
    FullyInspected,
    MetadataOnly,
    UnsupportedCompression,
    Truncated,
    ResourceLimitExceeded,
    InvalidArchive,
}

impl CompletenessStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CompletenessStatus::FullyInspected => "fully_inspected",
            CompletenessStatus::MetadataOnly => "metadata_only",
            CompletenessStatus::UnsupportedCompression => "unsupported_compression",
            CompletenessStatus::Truncated => "truncated",
            CompletenessStatus::ResourceLimitExceeded => "resource_limit_exceeded",
            CompletenessStatus::InvalidArchive => "invalid_archive",
        }
    }
}

/// Metadata and completeness status for a single archive entry.
#[derive(Debug, Clone)]
pub struct ArchiveEntry {
    pub name: String,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub method: u16,
    pub status: CompletenessStatus,
}

/// Complete read-only archive inspection report.
#[derive(Debug, Clone)]
pub struct ArchiveReport {
    pub target: String,
    pub format: String,
    pub entries_inspected: usize,
    pub fully_inspected: usize,
    pub unsupported_compression: usize,
    pub truncated: bool,
    pub total_uncompressed_bytes: u64,
    pub entries: Vec<ArchiveEntry>,
    pub alerts: Vec<String>,
    pub findings: Vec<Finding>,
}

/// Inspect a `.zip` or `.tar` file read-only without extracting to disk.
pub fn scan_archive(path: &Path) -> Result<ArchiveReport, String> {
    let f = File::open(path).map_err(|e| format!("open archive: {}", e))?;
    let mut buf = Vec::new();
    f.take(MAX_ARCHIVE_BYTES)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read archive: {}", e))?;

    let cats: HashSet<Category> = [
        Category::Secrets,
        Category::Sast,
        Category::Config,
        Category::AiSafety,
    ]
    .into_iter()
    .collect();

    if buf.starts_with(b"PK\x03\x04") || buf.starts_with(b"PK\x05\x06") {
        Ok(parse_zip(&path.display().to_string(), &buf, &cats))
    } else if buf.starts_with(b"\x1f\x8b\x08") {
        match crate::gzip::gunzip_bounded(&buf, MAX_ARCHIVE_BYTES as usize) {
            Ok(inflated) if is_tar(&inflated) => {
                let mut rep = parse_tar(&path.display().to_string(), &inflated, &cats);
                rep.format = "tar.gz".to_string();
                Ok(rep)
            }
            Ok(inflated) => {
                let mut rep = ArchiveReport {
                    target: path.display().to_string(),
                    format: "gzip".to_string(),
                    entries_inspected: 1,
                    fully_inspected: 0,
                    unsupported_compression: 0,
                    truncated: false,
                    total_uncompressed_bytes: inflated.len() as u64,
                    entries: Vec::new(),
                    alerts: Vec::new(),
                    findings: Vec::new(),
                };
                if let Ok(text) = std::str::from_utf8(&inflated) {
                    rep.findings.extend(analyze_file(
                        &format!("gzip://{}", path.display()),
                        text,
                        &cats,
                    ));
                    rep.fully_inspected = 1;
                }
                Ok(rep)
            }
            Err(crate::deflate::InflateError::OutputLimitExceeded) => {
                Err("gzip payload exceeded memory safety limit (possible zip-bomb)".to_string())
            }
            Err(crate::deflate::InflateError::InvalidData(msg)) => {
                Err(format!("invalid gzip archive: {}", msg))
            }
        }
    } else if is_tar(&buf) {
        Ok(parse_tar(&path.display().to_string(), &buf, &cats))
    } else {
        Err("unsupported archive format (expected .zip, .tar, or .tar.gz/.gz)".to_string())
    }
}

fn check_entry_name(name: &str, alerts: &mut Vec<String>) {
    if name.contains("../")
        || name.contains("..\\")
        || name.starts_with('/')
        || name.starts_with('\\')
    {
        alerts.push(format!("ZIP-SLIP: path traversal entry `{}`", name));
    }
    let lower = name.to_ascii_lowercase();
    let dbl = [
        ".pdf.exe",
        ".doc.exe",
        ".docx.exe",
        ".jpg.exe",
        ".png.exe",
        ".txt.exe",
        ".pdf.scr",
        ".zip.exe",
    ];
    if dbl.iter().any(|ext| lower.ends_with(ext)) {
        alerts.push(format!("DOUBLE-EXT: suspicious executable name `{}`", name));
    }
}

fn parse_zip(target: &str, data: &[u8], cats: &HashSet<Category>) -> ArchiveReport {
    let mut pos = 0usize;
    let mut entries = Vec::new();
    let mut entries_inspected = 0usize;
    let mut fully_inspected = 0usize;
    let mut unsupported_compression = 0usize;
    let mut truncated = false;
    let mut total_uncompressed = 0u64;
    let mut alerts = Vec::new();
    let mut findings = Vec::new();

    while pos + 30 <= data.len() {
        if &data[pos..pos + 4] != b"PK\x03\x04" {
            break;
        }
        if entries_inspected >= MAX_ENTRIES {
            truncated = true;
            break;
        }
        let method = u16::from_le_bytes([data[pos + 8], data[pos + 9]]);
        let comp_size = u32::from_le_bytes([
            data[pos + 18],
            data[pos + 19],
            data[pos + 20],
            data[pos + 21],
        ]) as u64;
        let uncomp_size = u32::from_le_bytes([
            data[pos + 22],
            data[pos + 23],
            data[pos + 24],
            data[pos + 25],
        ]) as u64;
        let name_len = u16::from_le_bytes([data[pos + 26], data[pos + 27]]) as usize;
        let extra_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;

        let name_start = pos + 30;
        let name_end = name_start.saturating_add(name_len);
        let data_start = name_end.saturating_add(extra_len);
        if name_end > data.len() || data_start > data.len() {
            truncated = true;
            break;
        }
        let name = String::from_utf8_lossy(&data[name_start..name_end]).to_string();
        entries_inspected += 1;
        total_uncompressed = total_uncompressed.saturating_add(uncomp_size);

        check_entry_name(&name, &mut alerts);
        if comp_size > 0 && uncomp_size / comp_size >= ZIP_BOMB_RATIO && uncomp_size >= 1024 * 1024
        {
            alerts.push(format!(
                "ZIP-BOMB: `{}` ratio {}:1 ({} -> {} bytes)",
                name,
                uncomp_size / comp_size,
                comp_size,
                uncomp_size
            ));
        }

        let data_end = data_start.saturating_add(comp_size as usize);
        let status = if data_end > data.len() {
            truncated = true;
            CompletenessStatus::Truncated
        } else if name.ends_with('/') {
            CompletenessStatus::MetadataOnly
        } else if method != 0 && method != 8 {
            unsupported_compression += 1;
            CompletenessStatus::UnsupportedCompression
        } else if (comp_size as usize) > MAX_ENTRY_SCAN_BYTES {
            CompletenessStatus::ResourceLimitExceeded
        } else {
            let owned_inflated;
            let payload: Option<&[u8]> = if method == 0 {
                Some(&data[data_start..data_end])
            } else {
                match crate::deflate::inflate_bounded(
                    &data[data_start..data_end],
                    MAX_ENTRY_SCAN_BYTES,
                ) {
                    Ok(buf) => {
                        owned_inflated = buf;
                        Some(owned_inflated.as_slice())
                    }
                    Err(crate::deflate::InflateError::OutputLimitExceeded) => {
                        entries.push(ArchiveEntry {
                            name,
                            compressed_size: comp_size,
                            uncompressed_size: uncomp_size,
                            method,
                            status: CompletenessStatus::ResourceLimitExceeded,
                        });
                        pos = data_end;
                        continue;
                    }
                    Err(crate::deflate::InflateError::InvalidData(_)) => {
                        entries.push(ArchiveEntry {
                            name,
                            compressed_size: comp_size,
                            uncompressed_size: uncomp_size,
                            method,
                            status: CompletenessStatus::InvalidArchive,
                        });
                        pos = data_end;
                        continue;
                    }
                }
            };
            let bytes = payload.unwrap_or(&[]);
            if name.to_ascii_lowercase().ends_with(".class") {
                if let Some(jrep) = prism_antivirus::java_class::inspect_java_class(bytes) {
                    for api in jrep.suspicious_apis {
                        alerts.push(format!("JVM-API in `{}`: {}", name, api));
                    }
                    fully_inspected += 1;
                    CompletenessStatus::FullyInspected
                } else {
                    CompletenessStatus::MetadataOnly
                }
            } else if let Ok(text) = std::str::from_utf8(bytes) {
                let lower_name = name.to_ascii_lowercase();
                if lower_name.ends_with("fabric.mod.json")
                    || lower_name.ends_with("mods.toml")
                    || lower_name.ends_with("manifest.mf")
                    || lower_name.ends_with("androidmanifest.xml")
                {
                    alerts.push(format!(
                        "MANIFEST: found `{}` ({} bytes)",
                        name,
                        bytes.len()
                    ));
                }
                let display = format!("archive://{}", name);
                findings.extend(analyze_file(&display, text, cats));
                fully_inspected += 1;
                CompletenessStatus::FullyInspected
            } else {
                // Binary entry: metadata/name checked, not text-scanned.
                CompletenessStatus::MetadataOnly
            }
        };

        entries.push(ArchiveEntry {
            name,
            compressed_size: comp_size,
            uncompressed_size: uncomp_size,
            method,
            status,
        });

        if data_end > data.len() {
            break;
        }
        pos = data_end;
    }

    ArchiveReport {
        target: target.to_string(),
        format: "zip".to_string(),
        entries_inspected,
        fully_inspected,
        unsupported_compression,
        truncated,
        total_uncompressed_bytes: total_uncompressed,
        entries,
        alerts,
        findings,
    }
}

fn is_tar(data: &[u8]) -> bool {
    data.len() >= 512 && (&data[257..262] == b"ustar")
}

fn parse_tar_octal(field: &[u8]) -> u64 {
    let s = String::from_utf8_lossy(field);
    let trimmed = s.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    u64::from_str_radix(trimmed, 8).unwrap_or(0)
}

fn parse_tar(target: &str, data: &[u8], cats: &HashSet<Category>) -> ArchiveReport {
    let mut pos = 0usize;
    let mut entries = Vec::new();
    let mut entries_inspected = 0usize;
    let mut fully_inspected = 0usize;
    let mut truncated = false;
    let mut total_uncompressed = 0u64;
    let mut alerts = Vec::new();
    let mut findings = Vec::new();

    while pos + 512 <= data.len() {
        let header = &data[pos..pos + 512];
        if header.iter().all(|&b| b == 0) {
            break;
        }
        if entries_inspected >= MAX_ENTRIES {
            truncated = true;
            break;
        }
        let name_end = header[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = String::from_utf8_lossy(&header[..name_end]).to_string();
        let size = parse_tar_octal(&header[124..136]);
        let typeflag = header[156];

        entries_inspected += 1;
        total_uncompressed = total_uncompressed.saturating_add(size);
        check_entry_name(&name, &mut alerts);

        let content_start = pos + 512;
        let content_end = content_start.saturating_add(size as usize);
        let status = if content_end > data.len() {
            truncated = true;
            CompletenessStatus::Truncated
        } else if typeflag != b'0' && typeflag != 0 {
            CompletenessStatus::MetadataOnly
        } else if (size as usize) > MAX_ENTRY_SCAN_BYTES {
            CompletenessStatus::ResourceLimitExceeded
        } else if let Ok(text) = std::str::from_utf8(&data[content_start..content_end]) {
            let display = format!("archive://{}", name);
            findings.extend(analyze_file(&display, text, cats));
            fully_inspected += 1;
            CompletenessStatus::FullyInspected
        } else {
            CompletenessStatus::MetadataOnly
        };

        entries.push(ArchiveEntry {
            name,
            compressed_size: size,
            uncompressed_size: size,
            method: 0,
            status,
        });

        if content_end > data.len() {
            break;
        }
        let padded = size.div_ceil(512) * 512;
        pos = content_start.saturating_add(padded as usize);
    }

    ArchiveReport {
        target: target.to_string(),
        format: "tar".to_string(),
        entries_inspected,
        fully_inspected,
        unsupported_compression: 0,
        truncated,
        total_uncompressed_bytes: total_uncompressed,
        entries,
        alerts,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_zip_entry(name: &str, method: u16, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&method.to_le_bytes()); // method (0=STORE, 8=DEFLATE)
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc32
        out.extend_from_slice(&(content.len() as u32).to_le_bytes());
        out.extend_from_slice(&(content.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(content);
        out
    }

    #[test]
    fn zip_inspector_reports_completeness_honestly_for_store_and_deflate() {
        let cats: HashSet<Category> = [Category::Secrets, Category::Sast].into_iter().collect();
        let mut zip = make_zip_entry("../evil/invoice.pdf.exe", 0, b"MZ");
        zip.extend_from_slice(&make_zip_entry(
            "config.env",
            0,
            b"AWS_KEY=AKIA9B8C7D6E5F4A3B2C\n",
        ));
        zip.extend_from_slice(&make_zip_entry(
            "deflated.txt",
            8,
            &[
                0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0x28, 0xcf, 0x2f, 0xca, 0x49, 0x01, 0x00,
            ],
        ));
        zip.extend_from_slice(&make_zip_entry("lzma.bin", 14, b"\x01\x02\x03"));
        let rep = parse_zip("test.zip", &zip, &cats);
        assert_eq!(rep.entries_inspected, 4);
        assert_eq!(rep.fully_inspected, 3);
        assert_eq!(rep.unsupported_compression, 1);
        assert_eq!(rep.entries[2].status, CompletenessStatus::FullyInspected);
        assert_eq!(
            rep.entries[3].status,
            CompletenessStatus::UnsupportedCompression
        );
        assert!(rep.alerts.iter().any(|a| a.contains("ZIP-SLIP")));
        assert!(rep.alerts.iter().any(|a| a.contains("DOUBLE-EXT")));
        assert!(!rep.findings.is_empty());
    }

    #[test]
    fn tar_inspector_catches_traversal_without_extraction() {
        let cats: HashSet<Category> = [Category::Secrets].into_iter().collect();
        let mut tar = vec![0u8; 1024];
        let name = b"../../etc/passwd";
        tar[..name.len()].copy_from_slice(name);
        tar[124..135].copy_from_slice(b"00000000000");
        tar[156] = b'0';
        tar[257..262].copy_from_slice(b"ustar");
        let rep = parse_tar("test.tar", &tar, &cats);
        assert_eq!(rep.entries_inspected, 1);
        assert_eq!(rep.fully_inspected, 1);
        assert!(rep.alerts.iter().any(|a| a.contains("ZIP-SLIP")));
    }
}
