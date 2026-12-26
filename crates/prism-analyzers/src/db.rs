//! Read-only offline SQLite 3 database header & structural diagnostics.
//!
//! Reads only the first 100 bytes (the SQLite database header) so even multi-GB
//! databases can be inspected instantaneously with constant memory.

use prism_core::json_escape;
use std::fs::File;
use std::io::Read;
use std::path::Path;

const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Structural metadata extracted from a SQLite 3 database header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteReport {
    pub path: String,
    pub file_size: u64,
    pub valid_magic: bool,
    pub page_size: u32,
    pub page_count_header: u32,
    pub expected_size_bytes: u64,
    pub size_consistent: bool,
    pub write_version: u8,
    pub read_version: u8,
    pub text_encoding: &'static str,
}

impl SqliteReport {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"path\":\"{}\",\"file_size\":{},\"valid_magic\":{},\"page_size\":{},\"page_count_header\":{},\"expected_size_bytes\":{},\"size_consistent\":{},\"write_version\":{},\"read_version\":{},\"text_encoding\":\"{}\"}}",
            json_escape(&self.path),
            self.file_size,
            self.valid_magic,
            self.page_size,
            self.page_count_header,
            self.expected_size_bytes,
            self.size_consistent,
            self.write_version,
            self.read_version,
            self.text_encoding,
        )
    }
}

/// Inspect a SQLite 3 file header on disk without loading the full database.
pub fn inspect_sqlite_file(path: &Path) -> Result<SqliteReport, String> {
    let mut f =
        File::open(path).map_err(|e| format!("failed to open {}: {}", path.display(), e))?;
    let file_size = f
        .metadata()
        .map_err(|e| format!("failed to stat {}: {}", path.display(), e))?
        .len();
    let mut header = [0u8; 100];
    let n = f
        .read(&mut header)
        .map_err(|e| format!("failed to read header of {}: {}", path.display(), e))?;
    if n < 100 {
        return Err(format!("file too small for SQLite 3 header ({} bytes)", n));
    }
    Ok(inspect_sqlite_header(
        &path.display().to_string(),
        file_size,
        &header,
    ))
}

/// Parse the 100-byte SQLite 3 header buffer.
pub fn inspect_sqlite_header(label: &str, file_size: u64, header: &[u8; 100]) -> SqliteReport {
    let valid_magic = &header[0..16] == SQLITE_MAGIC;
    let raw_page = u16::from_be_bytes([header[16], header[17]]);
    let page_size = if raw_page == 1 {
        65_536
    } else {
        u32::from(raw_page)
    };
    let write_version = header[18];
    let read_version = header[19];
    let page_count_header = u32::from_be_bytes([header[28], header[29], header[30], header[31]]);
    let expected_size_bytes = u64::from(page_count_header) * u64::from(page_size);
    let size_consistent =
        valid_magic && (page_count_header == 0 || expected_size_bytes == file_size);
    let enc_code = u32::from_be_bytes([header[56], header[57], header[58], header[59]]);
    let text_encoding = match enc_code {
        1 => "UTF-8",
        2 => "UTF-16le",
        3 => "UTF-16be",
        _ => "unknown",
    };

    SqliteReport {
        path: label.to_string(),
        file_size,
        valid_magic,
        page_size,
        page_count_header,
        expected_size_bytes,
        size_consistent,
        write_version,
        read_version,
        text_encoding,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_and_invalid_sqlite_headers() {
        let mut h = [0u8; 100];
        h[0..16].copy_from_slice(SQLITE_MAGIC);
        h[16..18].copy_from_slice(&4096u16.to_be_bytes());
        h[18] = 2;
        h[19] = 2;
        h[28..32].copy_from_slice(&10u32.to_be_bytes());
        h[56..60].copy_from_slice(&1u32.to_be_bytes());

        let rep = inspect_sqlite_header("test.db", 40_960, &h);
        assert!(rep.valid_magic);
        assert_eq!(rep.page_size, 4096);
        assert_eq!(rep.page_count_header, 10);
        assert!(rep.size_consistent);
        assert_eq!(rep.text_encoding, "UTF-8");

        let bad = [0u8; 100];
        assert!(!inspect_sqlite_header("bad.db", 100, &bad).valid_magic);
    }
}
