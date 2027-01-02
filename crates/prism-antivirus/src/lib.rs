//! Static, read-only antivirus & binary metadata intelligence for PRISM.
//!
//! Capabilities:
//! - PE32/PE32+, ELF (32/64-bit), and Mach-O (32/64-bit/fat) binary header parsing.
//! - Lightweight YARA-style literal indicator matching (zero external dependencies).
//! - Bounded-buffer Shannon entropy & packing anomaly hints via `prism-math`.
//! - Explicit verdict taxonomy that never equates "no detection" with "guaranteed safe".

pub mod doc_scan;
pub mod elf_checksec;
pub mod engines;
pub mod firmware;
pub mod java_class;
pub mod pe_deep;
pub mod strings;
pub mod wasm_go;
pub mod yara_lite;

use prism_core::json_escape;
use prism_math::{chi_squared_uniform, shannon_entropy, sliding_entropy};
use std::fs::File;
use std::io::Read;
use std::path::Path;

const MAX_SAMPLE_BYTES: usize = 512 * 1024;

/// Honest static-analysis verdict taxonomy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    ConfirmedDetection,
    Suspicious,
    HeuristicDetection,
    Unknown,
    CleanAccordingToAvailableEngines,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::ConfirmedDetection => "confirmed_detection",
            Verdict::Suspicious => "suspicious",
            Verdict::HeuristicDetection => "heuristic_detection",
            Verdict::Unknown => "unknown",
            Verdict::CleanAccordingToAvailableEngines => "clean_according_to_available_engines",
        }
    }
}

/// Detected executable binary format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryFormat {
    Pe,
    Elf,
    MachO,
    Unknown,
}

impl BinaryFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            BinaryFormat::Pe => "pe",
            BinaryFormat::Elf => "elf",
            BinaryFormat::MachO => "mach-o",
            BinaryFormat::Unknown => "unknown",
        }
    }
}

/// Parsed static header summary for PE, ELF, or Mach-O binaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryHeader {
    pub format: BinaryFormat,
    pub bitness: u8,
    pub section_count: Option<u16>,
    pub detail: String,
}

/// Lightweight YARA-style rule containing literal byte patterns and minimum match threshold.
#[derive(Debug, Clone)]
pub struct YaraRule {
    pub id: &'static str,
    pub description: &'static str,
    pub severity: &'static str,
    pub patterns: &'static [&'static str],
    pub min_matches: usize,
}

/// Built-in conservative static indicator rules (testable, zero false-alarm EICAR + script drops).
pub fn builtin_yara_rules() -> Vec<YaraRule> {
    vec![
        YaraRule {
            id: "AV-EICAR-TEST",
            description: "Standard EICAR antivirus test string",
            severity: "confirmed",
            patterns: &["EICAR-STANDARD-ANTIVIRUS-TEST-FILE"],
            min_matches: 1,
        },
        YaraRule {
            id: "AV-SUSP-PS-ENC",
            description: "PowerShell encoded command indicator",
            severity: "suspicious",
            patterns: &["powershell", "-encodedcommand"],
            min_matches: 2,
        },
        YaraRule {
            id: "AV-SUSP-DL-EXEC",
            description: "Download-and-execute script pattern",
            severity: "suspicious",
            patterns: &["curl ", "| sh"],
            min_matches: 2,
        },
    ]
}

/// Match rules against a byte buffer (case-insensitive ASCII).
pub fn scan_yara_rules(
    bytes: &[u8],
    rules: &[YaraRule],
) -> Vec<(&'static str, &'static str, &'static str)> {
    let lower = String::from_utf8_lossy(bytes).to_ascii_lowercase();
    let mut hits = Vec::new();
    for r in rules {
        let count = r
            .patterns
            .iter()
            .filter(|p| lower.contains(&p.to_ascii_lowercase()))
            .count();
        if count >= r.min_matches {
            hits.push((r.id, r.severity, r.description));
        }
    }
    hits
}

/// Per-section PE entropy summary (for packer / encrypted payload detection).
#[derive(Debug, Clone, PartialEq)]
pub struct PeSectionInfo {
    pub name: String,
    pub raw_size: u32,
    pub entropy_bits: f64,
    pub high_entropy_packed: bool,
}

/// Parse PE section headers and compute per-section Shannon entropy (read-only).
pub fn analyze_pe_sections(bytes: &[u8]) -> Vec<PeSectionInfo> {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return Vec::new();
    }
    let pe_off = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    if pe_off + 24 > bytes.len() || &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return Vec::new();
    }
    let num_sections = u16::from_le_bytes([bytes[pe_off + 6], bytes[pe_off + 7]]) as usize;
    let opt_size = u16::from_le_bytes([bytes[pe_off + 20], bytes[pe_off + 21]]) as usize;
    let sec_start = pe_off + 24 + opt_size;

    let mut out = Vec::new();
    for i in 0..num_sections.min(32) {
        let off = sec_start + i * 40;
        if off + 40 > bytes.len() {
            break;
        }
        let name_end = bytes[off..off + 8]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(8);
        let name = String::from_utf8_lossy(&bytes[off..off + name_end]).to_string();
        let raw_size = u32::from_le_bytes([
            bytes[off + 16],
            bytes[off + 17],
            bytes[off + 18],
            bytes[off + 19],
        ]);
        let raw_ptr = u32::from_le_bytes([
            bytes[off + 20],
            bytes[off + 21],
            bytes[off + 22],
            bytes[off + 23],
        ]) as usize;
        let end = raw_ptr.saturating_add(raw_size as usize).min(bytes.len());
        let entropy = if raw_ptr < end && raw_size > 0 {
            shannon_entropy(&bytes[raw_ptr..end])
        } else {
            0.0
        };
        out.push(PeSectionInfo {
            name,
            raw_size,
            entropy_bits: entropy,
            high_entropy_packed: raw_size >= 256 && entropy >= 7.2,
        });
    }
    out
}

/// Detect disguised executables whose file extension claims to be a document/image.
pub fn has_extension_mismatch(path: &Path, format: BinaryFormat) -> bool {
    if format == BinaryFormat::Unknown {
        return false;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "pdf"
            | "jpg"
            | "jpeg"
            | "png"
            | "gif"
            | "txt"
            | "doc"
            | "docx"
            | "xls"
            | "xlsx"
            | "mp3"
            | "mp4"
    )
}

/// Parse ELF64 little-endian section headers and compute per-section Shannon entropy.
pub fn analyze_elf64_sections(bytes: &[u8]) -> Vec<PeSectionInfo> {
    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" || bytes[4] != 2 || bytes[5] != 1 {
        return Vec::new();
    }
    let shoff = u64::from_le_bytes([
        bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
    ]) as usize;
    let shentsize = u16::from_le_bytes([bytes[58], bytes[59]]) as usize;
    let shnum = u16::from_le_bytes([bytes[60], bytes[61]]) as usize;
    if shoff == 0 || shentsize < 64 || shnum == 0 {
        return Vec::new();
    }

    let mut out = Vec::new();
    for i in 0..shnum.min(64) {
        let off = shoff.saturating_add(i.saturating_mul(shentsize));
        if off + 64 > bytes.len() {
            break;
        }
        let sec_offset = u64::from_le_bytes([
            bytes[off + 24],
            bytes[off + 25],
            bytes[off + 26],
            bytes[off + 27],
            bytes[off + 28],
            bytes[off + 29],
            bytes[off + 30],
            bytes[off + 31],
        ]) as usize;
        let sec_size = u64::from_le_bytes([
            bytes[off + 32],
            bytes[off + 33],
            bytes[off + 34],
            bytes[off + 35],
            bytes[off + 36],
            bytes[off + 37],
            bytes[off + 38],
            bytes[off + 39],
        ]) as usize;
        let end = sec_offset.saturating_add(sec_size).min(bytes.len());
        let entropy = if sec_offset < end && sec_size > 0 {
            shannon_entropy(&bytes[sec_offset..end])
        } else {
            0.0
        };
        out.push(PeSectionInfo {
            name: format!("section_{}", i),
            raw_size: sec_size.min(u32::MAX as usize) as u32,
            entropy_bits: entropy,
            high_entropy_packed: sec_size >= 256 && entropy >= 7.2,
        });
    }
    out
}

/// Parse Mach-O 64-bit little-endian `LC_SEGMENT_64` sections and compute Shannon entropy.
pub fn analyze_macho64_sections(bytes: &[u8]) -> Vec<PeSectionInfo> {
    // MH_MAGIC_64 (little-endian: 0xfeedfacf -> cf fa ed fe)
    if bytes.len() < 32 || &bytes[0..4] != b"\xcf\xfa\xed\xfe" {
        return Vec::new();
    }
    let ncmds = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]) as usize;
    let mut off = 32usize;
    let mut out = Vec::new();

    for _ in 0..ncmds.min(64) {
        if off + 8 > bytes.len() {
            break;
        }
        let cmd = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        let cmdsize = u32::from_le_bytes([
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ]) as usize;
        if cmdsize < 8 || off + cmdsize > bytes.len() {
            break;
        }
        // LC_SEGMENT_64 = 0x19
        if cmd == 0x19 && cmdsize >= 72 {
            let nsects = u32::from_le_bytes([
                bytes[off + 64],
                bytes[off + 65],
                bytes[off + 66],
                bytes[off + 67],
            ]) as usize;
            let mut sec_off = off + 72;
            for _ in 0..nsects.min(32) {
                if sec_off + 80 > off + cmdsize {
                    break;
                }
                let name_end = bytes[sec_off..sec_off + 16]
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(16);
                let name = String::from_utf8_lossy(&bytes[sec_off..sec_off + name_end]).to_string();
                let size = u64::from_le_bytes([
                    bytes[sec_off + 40],
                    bytes[sec_off + 41],
                    bytes[sec_off + 42],
                    bytes[sec_off + 43],
                    bytes[sec_off + 44],
                    bytes[sec_off + 45],
                    bytes[sec_off + 46],
                    bytes[sec_off + 47],
                ]) as usize;
                let file_off = u32::from_le_bytes([
                    bytes[sec_off + 48],
                    bytes[sec_off + 49],
                    bytes[sec_off + 50],
                    bytes[sec_off + 51],
                ]) as usize;
                let end = file_off.saturating_add(size).min(bytes.len());
                let entropy = if file_off < end && size > 0 {
                    shannon_entropy(&bytes[file_off..end])
                } else {
                    0.0
                };
                out.push(PeSectionInfo {
                    name,
                    raw_size: size.min(u32::MAX as usize) as u32,
                    entropy_bits: entropy,
                    high_entropy_packed: size >= 256 && entropy >= 7.2,
                });
                sec_off += 80;
            }
        }
        off += cmdsize;
    }
    out
}

/// Complete static antivirus intelligence report for a single file.
#[derive(Debug, Clone)]
pub struct AvReport {
    pub path: String,
    pub file_size: u64,
    pub sample_bytes: usize,
    pub format: BinaryFormat,
    pub header_detail: String,
    pub entropy_bits: f64,
    pub peak_window_entropy: f64,
    pub matches: Vec<(String, String, String)>,
    pub verdict: Verdict,
    pub notes: Vec<String>,
}

impl AvReport {
    pub fn to_json(&self) -> String {
        let matches_json: Vec<String> = self
            .matches
            .iter()
            .map(|(id, sev, desc)| {
                format!(
                    "{{\"rule_id\":\"{}\",\"severity\":\"{}\",\"description\":\"{}\"}}",
                    json_escape(id),
                    json_escape(sev),
                    json_escape(desc)
                )
            })
            .collect();
        let notes_json: Vec<String> = self
            .notes
            .iter()
            .map(|n| format!("\"{}\"", json_escape(n)))
            .collect();
        format!(
            "{{\"path\":\"{}\",\"file_size\":{},\"sample_bytes\":{},\"format\":\"{}\",\"header_detail\":\"{}\",\"entropy_bits\":{:.4},\"peak_window_entropy\":{:.4},\"verdict\":\"{}\",\"matches\":[{}],\"notes\":[{}]}}",
            json_escape(&self.path),
            self.file_size,
            self.sample_bytes,
            self.format.as_str(),
            json_escape(&self.header_detail),
            self.entropy_bits,
            self.peak_window_entropy,
            self.verdict.as_str(),
            matches_json.join(","),
            notes_json.join(","),
        )
    }
}

/// Heuristic check for Windows process-injection API name clusters in PE bytes.
pub fn find_pe_injection_api_cluster(bytes: &[u8]) -> Vec<&'static str> {
    const APIS: &[&str] = &[
        "VirtualAllocEx",
        "WriteProcessMemory",
        "CreateRemoteThread",
        "NtCreateThreadEx",
        "QueueUserAPC",
        "SetWindowsHookEx",
        "URLDownloadToFile",
    ];
    let found: Vec<&'static str> = APIS
        .iter()
        .copied()
        .filter(|api| {
            let b = api.as_bytes();
            bytes.windows(b.len()).any(|w| w == b)
        })
        .collect();
    // Only flag as a cluster when 2+ high-risk APIs appear together to reduce false positives.
    if found.len() >= 2 {
        found
    } else {
        Vec::new()
    }
}

/// Return names of PE sections marked both writable (`0x8000_0000`) and executable (`0x2000_0000`).
pub fn find_pe_rwx_sections(bytes: &[u8]) -> Vec<String> {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return Vec::new();
    }
    let pe_off = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    if pe_off + 24 > bytes.len() || &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return Vec::new();
    }
    let n_sections = u16::from_le_bytes([bytes[pe_off + 6], bytes[pe_off + 7]]) as usize;
    let opt_sz = u16::from_le_bytes([bytes[pe_off + 20], bytes[pe_off + 21]]) as usize;
    let sec_start = pe_off + 24 + opt_sz;
    let mut out = Vec::new();
    for i in 0..n_sections.min(64) {
        let off = sec_start + i * 40;
        if off + 40 > bytes.len() {
            break;
        }
        let chars = u32::from_le_bytes([
            bytes[off + 36],
            bytes[off + 37],
            bytes[off + 38],
            bytes[off + 39],
        ]);
        const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
        const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
        if (chars & IMAGE_SCN_MEM_EXECUTE) != 0 && (chars & IMAGE_SCN_MEM_WRITE) != 0 {
            let name = String::from_utf8_lossy(&bytes[off..off + 8])
                .trim_end_matches('\0')
                .to_string();
            out.push(name);
        }
    }
    out
}

/// Parse PE32/PE32+, ELF32/ELF64, or Mach-O binary headers from leading bytes.
pub fn parse_binary_header(bytes: &[u8]) -> BinaryHeader {
    if bytes.len() >= 64 && &bytes[0..2] == b"MZ" {
        let pe_off = u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]) as usize;
        if pe_off + 24 <= bytes.len() && &bytes[pe_off..pe_off + 4] == b"PE\0\0" {
            let machine = u16::from_le_bytes([bytes[pe_off + 4], bytes[pe_off + 5]]);
            let sections = u16::from_le_bytes([bytes[pe_off + 6], bytes[pe_off + 7]]);
            let opt_magic = if pe_off + 26 <= bytes.len() {
                u16::from_le_bytes([bytes[pe_off + 24], bytes[pe_off + 25]])
            } else {
                0
            };
            let bitness = match opt_magic {
                0x20b => 64,
                0x10b => 32,
                _ => 0,
            };
            return BinaryHeader {
                format: BinaryFormat::Pe,
                bitness,
                section_count: Some(sections),
                detail: format!(
                    "PE{} machine=0x{:04x} sections={}",
                    bitness, machine, sections
                ),
            };
        }
    }

    if bytes.len() >= 20 && &bytes[0..4] == b"\x7fELF" {
        let bitness = match bytes[4] {
            1 => 32,
            2 => 64,
            _ => 0,
        };
        let endian = match bytes[5] {
            1 => "LE",
            2 => "BE",
            _ => "?",
        };
        return BinaryHeader {
            format: BinaryFormat::Elf,
            bitness,
            section_count: None,
            detail: format!("ELF{} {}", bitness, endian),
        };
    }

    if bytes.len() >= 4 {
        let magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let macho = match magic {
            0xfeed_face | 0xcefa_edfe => Some((32, "Mach-O 32-bit")),
            0xfeed_facf | 0xcffa_edfe => Some((64, "Mach-O 64-bit")),
            0xcafe_babe | 0xbeba_feca => Some((0, "Mach-O Fat/Universal")),
            _ => None,
        };
        if let Some((bits, desc)) = macho {
            return BinaryHeader {
                format: BinaryFormat::MachO,
                bitness: bits,
                section_count: None,
                detail: desc.to_string(),
            };
        }
    }

    BinaryHeader {
        format: BinaryFormat::Unknown,
        bitness: 0,
        section_count: None,
        detail: "Non-executable or unrecognized format".to_string(),
    }
}

/// Inspect a file on disk using a bounded read (never executes the file).
pub fn scan_file_static(path: &Path) -> Result<AvReport, String> {
    let mut f =
        File::open(path).map_err(|e| format!("failed to open {}: {}", path.display(), e))?;
    let file_size = f
        .metadata()
        .map_err(|e| format!("failed to stat {}: {}", path.display(), e))?
        .len();
    let mut sample = Vec::new();
    let mut reader = (&mut f).take(MAX_SAMPLE_BYTES as u64);
    reader
        .read_to_end(&mut sample)
        .map_err(|e| format!("failed to read {}: {}", path.display(), e))?;

    Ok(analyze_bytes(
        &path.display().to_string(),
        file_size,
        &sample,
    ))
}

/// Perform static AV analysis on an in-memory byte slice.
pub fn analyze_bytes(label: &str, file_size: u64, sample: &[u8]) -> AvReport {
    let header = parse_binary_header(sample);
    let entropy_bits = shannon_entropy(sample);
    let chi2 = chi_squared_uniform(sample);
    let peak_window_entropy = sliding_entropy(sample, 256, 256)
        .iter()
        .map(|&(_, h)| h)
        .fold(0.0f64, f64::max);

    let rules = builtin_yara_rules();
    let rule_hits = scan_yara_rules(sample, &rules);
    let mut matches = Vec::new();
    let mut notes = Vec::new();
    let mut verdict = Verdict::CleanAccordingToAvailableEngines;

    for (id, sev, desc) in rule_hits {
        matches.push((id.to_string(), sev.to_string(), desc.to_string()));
        if sev == "confirmed" {
            verdict = Verdict::ConfirmedDetection;
        } else if verdict != Verdict::ConfirmedDetection {
            verdict = Verdict::Suspicious;
        }
    }

    if has_extension_mismatch(Path::new(label), header.format) {
        matches.push((
            "AV-EXT-MISMATCH".to_string(),
            "suspicious".to_string(),
            format!(
                "Executable binary ({}) disguised with non-executable extension",
                header.format.as_str()
            ),
        ));
        if verdict != Verdict::ConfirmedDetection {
            verdict = Verdict::Suspicious;
        }
    }

    if entropy_bits >= 7.2 && sample.len() >= 1024 {
        let nature = if chi2 < 350.0 {
            "near-uniform random/encrypted"
        } else {
            "compressed/structured high-entropy"
        };
        notes.push(format!(
            "High entropy {:.2} bits/byte (chi2={:.1}, {})",
            entropy_bits, chi2, nature
        ));
    }

    if header.format == BinaryFormat::Pe {
        if let Some(deep) = pe_deep::inspect_pe_deep(sample) {
            notes.push(format!(
                "PE deep: overlay={}B authenticode_header={} dll_hints=[{}]",
                deep.overlay_bytes,
                deep.has_authenticode_header,
                deep.dll_hints.join(", ")
            ));
            if deep.overlay_bytes >= 64 * 1024 {
                notes.push(format!(
                    "Large trailing PE overlay ({} bytes) — inspect for embedded payload/installer",
                    deep.overlay_bytes
                ));
            }
        }
        let inj_apis = find_pe_injection_api_cluster(sample);
        if !inj_apis.is_empty() {
            matches.push((
                "AV-PE-INJ-CLUSTER".to_string(),
                "suspicious".to_string(),
                format!(
                    "PE references process-injection API cluster: {}",
                    inj_apis.join(", ")
                ),
            ));
            if verdict != Verdict::ConfirmedDetection {
                verdict = Verdict::Suspicious;
            }
        }
        let rwx = find_pe_rwx_sections(sample);
        if !rwx.is_empty() {
            notes.push(format!(
                "Writable+executable (RWX) PE section(s) detected: {}",
                rwx.join(", ")
            ));
            if verdict != Verdict::ConfirmedDetection {
                verdict = Verdict::Suspicious;
            }
        }
        let packed_sections: Vec<String> = analyze_pe_sections(sample)
            .into_iter()
            .filter(|s| s.high_entropy_packed)
            .map(|s| format!("{} ({:.2}b)", s.name, s.entropy_bits))
            .collect();
        if !packed_sections.is_empty() {
            notes.push(format!(
                "High-entropy PE section(s) detected (possible packer/encryption): {}",
                packed_sections.join(", ")
            ));
            if verdict == Verdict::CleanAccordingToAvailableEngines {
                verdict = Verdict::HeuristicDetection;
            }
        }
    }

    if header.format == BinaryFormat::MachO {
        let risky_ent = pe_deep::find_macho_risky_entitlements(sample);
        if !risky_ent.is_empty() {
            matches.push((
                "AV-MACHO-ENTITLEMENT".to_string(),
                "suspicious".to_string(),
                format!(
                    "Mach-O references risky entitlements: {}",
                    risky_ent.join(", ")
                ),
            ));
            if verdict != Verdict::ConfirmedDetection {
                verdict = Verdict::Suspicious;
            }
        }
        let packed_macho: Vec<String> = analyze_macho64_sections(sample)
            .into_iter()
            .filter(|s| s.high_entropy_packed)
            .map(|s| format!("{} ({:.2}b)", s.name, s.entropy_bits))
            .collect();
        if !packed_macho.is_empty() {
            notes.push(format!(
                "High-entropy Mach-O 64 section(s) detected (possible packer/encryption): {}",
                packed_macho.join(", ")
            ));
            if verdict == Verdict::CleanAccordingToAvailableEngines {
                verdict = Verdict::HeuristicDetection;
            }
        }
    }

    if header.format == BinaryFormat::Elf {
        if let Some(cs) = elf_checksec::analyze_elf64_checksec(sample) {
            notes.push(format!("ELF64 checksec: {}", cs.summary()));
            if cs.has_rpath {
                notes.push(
                    "ELF64 uses legacy DT_RPATH (library hijack risk vs DT_RUNPATH)".to_string(),
                );
            }
            if cs.rwx_segments > 0 && verdict != Verdict::ConfirmedDetection {
                verdict = Verdict::Suspicious;
            }
        }
        let packed_elf: Vec<String> = analyze_elf64_sections(sample)
            .into_iter()
            .filter(|s| s.high_entropy_packed)
            .map(|s| format!("{} ({:.2}b)", s.name, s.entropy_bits))
            .collect();
        if !packed_elf.is_empty() {
            notes.push(format!(
                "High-entropy ELF64 section(s) detected (possible packer/encryption): {}",
                packed_elf.join(", ")
            ));
            if verdict == Verdict::CleanAccordingToAvailableEngines {
                verdict = Verdict::HeuristicDetection;
            }
        }
    }

    // Document static inspection (PDF, Office OOXML macros, SVG active content/XXE).
    for df in doc_scan::inspect_document_bytes(label, sample) {
        matches.push((
            df.rule_id.to_string(),
            df.severity.to_string(),
            df.description.to_string(),
        ));
        if df.severity == "suspicious" && verdict != Verdict::ConfirmedDetection {
            verdict = Verdict::Suspicious;
        } else if verdict == Verdict::CleanAccordingToAvailableEngines {
            verdict = Verdict::HeuristicDetection;
        }
    }

    // Firmware / overlay magic carving (read-only, non-zero offsets only).
    if matches!(
        header.format,
        BinaryFormat::Pe | BinaryFormat::Elf | BinaryFormat::MachO | BinaryFormat::Unknown
    ) && !label.to_ascii_lowercase().ends_with(".rs")
        && !label.to_ascii_lowercase().ends_with(".md")
    {
        let carved = firmware::scan_embedded_regions(sample);
        if !carved.is_empty() {
            let summary: Vec<String> = carved
                .iter()
                .take(8)
                .map(|r| format!("{}@0x{:x}", r.format, r.offset))
                .collect();
            notes.push(format!(
                "Embedded format signature(s) carved ({} found): {}",
                carved.len(),
                summary.join(", ")
            ));
            if carved.iter().any(|r| r.format == "PEM-KEY") {
                matches.push((
                    "AV-EMBED-PEM-KEY".to_string(),
                    "suspicious".to_string(),
                    "Embedded PEM private key marker found inside binary (redacted)".to_string(),
                ));
                if verdict != Verdict::ConfirmedDetection {
                    verdict = Verdict::Suspicious;
                }
            }
        }
    }

    // Built-in YARA-lite hex-mask rules (wildcards + filesize caps).
    let yl_rules = [
        yara_lite::YaraLiteRule {
            id: "YL-UPX-MARKER",
            description: "UPX packer signature (55 50 58 21)",
            hex_patterns: vec!["55 50 58 21", "55 50 58 30"],
            min_matches: 1,
            max_filesize: Some(MAX_SAMPLE_BYTES),
        },
        yara_lite::YaraLiteRule {
            id: "YL-PDF-JS-HEX",
            description: "PDF /JavaScript token sequence",
            hex_patterns: vec!["2F 4A 61 76 61 53 63 72 69 70 74"],
            min_matches: 1,
            max_filesize: Some(MAX_SAMPLE_BYTES),
        },
    ];
    for (rid, desc) in yara_lite::scan_yara_lite(sample, &yl_rules) {
        if !matches.iter().any(|(id, _, _)| id == rid) {
            notes.push(format!("YARA-lite match [{}]: {}", rid, desc));
        }
    }

    if let Some(wi) = wasm_go::inspect_wasm(sample) {
        notes.push(wi.summary());
    }
    if wasm_go::has_go_buildinfo(sample) {
        notes.push("Go binary metadata detected (go.buildinfo)".to_string());
    }

    // Check JVM `.class` files (distinguish Java class version >= 45 from Mach-O Fat header).
    if sample.len() >= 10 && &sample[0..4] == b"\xCA\xFE\xBA\xBE" {
        let major = u16::from_be_bytes([sample[6], sample[7]]);
        if (45..=75).contains(&major) {
            if let Some(jrep) = java_class::inspect_java_class(sample) {
                notes.push(format!(
                    "JVM bytecode detected: {} (major {}, {} UTF-8 constant-pool entries)",
                    jrep.java_release, jrep.major_version, jrep.utf8_strings
                ));
                for api in jrep.suspicious_apis {
                    matches.push((
                        "AV-JVM-RISKY-API".to_string(),
                        "suspicious".to_string(),
                        api,
                    ));
                    if verdict != Verdict::ConfirmedDetection {
                        verdict = Verdict::Suspicious;
                    }
                }
            }
        }
    }

    if header.format != BinaryFormat::Unknown {
        for ind in strings::scan_binary_strings(sample) {
            matches.push((
                ind.rule_id.to_string(),
                ind.severity.to_string(),
                format!("{} [{}]", ind.description, ind.snippet),
            ));
            if verdict != Verdict::ConfirmedDetection {
                verdict = Verdict::Suspicious;
            }
        }
    }

    if header.format != BinaryFormat::Unknown && peak_window_entropy >= 7.35 {
        notes.push(format!(
            "High peak window entropy ({:.2} bits/byte) in executable; possibly packed/encrypted/compressed.",
            peak_window_entropy
        ));
        if matches.is_empty() {
            verdict = Verdict::HeuristicDetection;
        }
    }

    if sample.is_empty() {
        verdict = Verdict::Unknown;
        notes.push("Empty file — insufficient data for classification.".to_string());
    }

    if matches.is_empty() && verdict == Verdict::CleanAccordingToAvailableEngines {
        notes.push("No built-in static indicator matched (external AV engines were not invoked; absence of detection does not guarantee safety).".to_string());
    }

    AvReport {
        path: label.to_string(),
        file_size,
        sample_bytes: sample.len(),
        format: header.format,
        header_detail: header.detail,
        entropy_bits,
        peak_window_entropy,
        matches,
        verdict,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pe_elf_and_macho_headers() {
        let mut pe = vec![0u8; 128];
        pe[0..2].copy_from_slice(b"MZ");
        pe[60..64].copy_from_slice(&64u32.to_le_bytes());
        pe[64..68].copy_from_slice(b"PE\0\0");
        pe[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[70..72].copy_from_slice(&5u16.to_le_bytes());
        pe[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
        let h_pe = parse_binary_header(&pe);
        assert_eq!(h_pe.format, BinaryFormat::Pe);
        assert_eq!(h_pe.bitness, 64);
        assert_eq!(h_pe.section_count, Some(5));

        let mut elf = vec![0u8; 32];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        let h_elf = parse_binary_header(&elf);
        assert_eq!(h_elf.format, BinaryFormat::Elf);
        assert_eq!(h_elf.bitness, 64);

        let macho = [0xcf, 0xfa, 0xed, 0xfe, 0x00, 0x00, 0x00, 0x00];
        let h_macho = parse_binary_header(&macho);
        assert_eq!(h_macho.format, BinaryFormat::MachO);
        assert_eq!(h_macho.bitness, 64);
    }

    #[test]
    fn detects_eicar_and_suspicious_script_with_honest_clean_verdict() {
        let eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let r1 = analyze_bytes("eicar.com", eicar.len() as u64, eicar);
        assert_eq!(r1.verdict, Verdict::ConfirmedDetection);
        assert!(r1.to_json().contains("AV-EICAR-TEST"));

        let ps = b"powershell.exe -EncodedCommand SQBFAFgA";
        let r2 = analyze_bytes("drop.ps1", ps.len() as u64, ps);
        assert_eq!(r2.verdict, Verdict::Suspicious);

        let benign = b"hello world\n";
        let r3 = analyze_bytes("readme.txt", benign.len() as u64, benign);
        assert_eq!(r3.verdict, Verdict::CleanAccordingToAvailableEngines);
        assert!(r3.notes[0].contains("does not guarantee safety"));
    }

    #[test]
    fn handles_empty_input_as_unknown() {
        let r = analyze_bytes("empty.bin", 0, &[]);
        assert_eq!(r.verdict, Verdict::Unknown);
    }
}
