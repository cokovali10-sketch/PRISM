//! Zero-dependency read-only inspectors for WebAssembly (`.wasm`) modules and Go `go.buildinfo`.

/// Summary extracted from a WebAssembly binary header and section table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmInfo {
    pub version: u32,
    pub section_count: usize,
    pub has_imports: bool,
    pub has_exports: bool,
    pub has_memory: bool,
    pub has_code: bool,
}

impl WasmInfo {
    pub fn summary(&self) -> String {
        format!(
            "WASM v{} sections={} imports={} exports={} memory={} code={}",
            self.version,
            self.section_count,
            self.has_imports,
            self.has_exports,
            self.has_memory,
            self.has_code
        )
    }
}

/// Parse a WebAssembly binary module header and LEB128 section headers safely.
pub fn inspect_wasm(bytes: &[u8]) -> Option<WasmInfo> {
    if bytes.len() < 8 || &bytes[0..4] != b"\0asm" {
        return None;
    }
    let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let mut pos = 8usize;
    let mut section_count = 0usize;
    let mut has_imports = false;
    let mut has_exports = false;
    let mut has_memory = false;
    let mut has_code = false;

    while pos < bytes.len() && section_count < 256 {
        let sec_id = bytes[pos];
        pos += 1;
        let Some((sec_len, consumed)) = read_uleb128(&bytes[pos..]) else {
            break;
        };
        pos += consumed;
        if sec_len > bytes.len().saturating_sub(pos) {
            break;
        }
        section_count += 1;
        match sec_id {
            2 => has_imports = true,
            5 => has_memory = true,
            7 => has_exports = true,
            10 => has_code = true,
            _ => {}
        }
        pos += sec_len;
    }

    Some(WasmInfo {
        version,
        section_count,
        has_imports,
        has_exports,
        has_memory,
        has_code,
    })
}

/// Detect embedded Go compiler build metadata (`\xff Go buildinf:`) in a binary.
pub fn has_go_buildinfo(bytes: &[u8]) -> bool {
    const MAGIC: &[u8] = b"\xff Go buildinf:";
    bytes.windows(MAGIC.len()).any(|w| w == MAGIC)
}

fn read_uleb128(data: &[u8]) -> Option<(usize, usize)> {
    let mut val = 0usize;
    let mut shift = 0u32;
    for (i, &b) in data.iter().take(5).enumerate() {
        val |= ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            return Some((val, i + 1));
        }
        shift += 7;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wasm_sections_and_go_buildinfo() {
        // Minimal WASM v1 with import (id=2), memory (id=5), export (id=7), code (id=10)
        let wasm = [
            0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00, // magic + version 1
            2, 1, 0, // import section (len 1)
            5, 1, 0, // memory section (len 1)
            7, 1, 0, // export section (len 1)
            10, 1, 0, // code section (len 1)
        ];
        let info = inspect_wasm(&wasm).unwrap();
        assert_eq!(info.version, 1);
        assert_eq!(info.section_count, 4);
        assert!(info.has_imports && info.has_memory && info.has_exports && info.has_code);
        assert!(inspect_wasm(b"not-wasm").is_none());

        assert!(has_go_buildinfo(b"header \xff Go buildinf:go1.22.0 tail"));
        assert!(!has_go_buildinfo(b"plain binary bytes"));
    }
}
