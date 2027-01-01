//! Deep static PE (overlay, Authenticode header presence, DLL hints) & Mach-O entitlements inspector.

/// Metadata extracted from PE trailing overlay and security directory header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeDeepInfo {
    pub overlay_bytes: u64,
    pub has_authenticode_header: bool,
    pub dll_hints: Vec<String>,
}

/// Inspect PE32/PE32+ trailing overlay size, Authenticode directory presence, and DLL references.
///
/// Note: `has_authenticode_header == true` indicates only that the PE security directory entry
/// is non-zero — it does NOT cryptographically verify certificate chains or signatures.
pub fn inspect_pe_deep(bytes: &[u8]) -> Option<PeDeepInfo> {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return None;
    }
    let pe_off = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    if pe_off + 24 > bytes.len() || &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return None;
    }
    let n_sections = u16::from_le_bytes([bytes[pe_off + 6], bytes[pe_off + 7]]) as usize;
    let opt_sz = u16::from_le_bytes([bytes[pe_off + 20], bytes[pe_off + 21]]) as usize;
    let opt_off = pe_off + 24;
    if opt_off + opt_sz > bytes.len() || opt_sz < 2 {
        return None;
    }

    let magic = u16::from_le_bytes([bytes[opt_off], bytes[opt_off + 1]]);
    // DataDirectory[4] is IMAGE_DIRECTORY_ENTRY_SECURITY (Authenticode).
    let sec_dir_off = match magic {
        0x10b => opt_off + 96 + 4 * 8,  // PE32
        0x20b => opt_off + 112 + 4 * 8, // PE32+
        _ => usize::MAX,
    };
    let has_authenticode_header = if sec_dir_off != usize::MAX && sec_dir_off + 8 <= bytes.len() {
        let va = u32::from_le_bytes(bytes[sec_dir_off..sec_dir_off + 4].try_into().ok()?);
        let sz = u32::from_le_bytes(bytes[sec_dir_off + 4..sec_dir_off + 8].try_into().ok()?);
        va > 0 && sz > 0
    } else {
        false
    };

    let sec_start = opt_off + opt_sz;
    let mut max_end = sec_start.saturating_add(n_sections.min(96) * 40) as u64;
    for i in 0..n_sections.min(96) {
        let off = sec_start + i * 40;
        if off + 40 > bytes.len() {
            break;
        }
        let raw_sz = u32::from_le_bytes(bytes[off + 16..off + 20].try_into().ok()?) as u64;
        let raw_ptr = u32::from_le_bytes(bytes[off + 20..off + 24].try_into().ok()?) as u64;
        if raw_sz > 0 {
            max_end = max_end.max(raw_ptr.saturating_add(raw_sz));
        }
    }
    let overlay_bytes = (bytes.len() as u64).saturating_sub(max_end);

    let dll_hints = extract_dll_hints(bytes);
    Some(PeDeepInfo {
        overlay_bytes,
        has_authenticode_header,
        dll_hints,
    })
}

fn extract_dll_hints(bytes: &[u8]) -> Vec<String> {
    const COMMON: &[&str] = &[
        "kernel32.dll",
        "ntdll.dll",
        "user32.dll",
        "advapi32.dll",
        "ws2_32.dll",
        "wininet.dll",
        "winhttp.dll",
        "crypt32.dll",
        "shell32.dll",
        "urlmon.dll",
    ];
    let lower = String::from_utf8_lossy(bytes).to_ascii_lowercase();
    COMMON
        .iter()
        .filter(|d| lower.contains(*d))
        .map(|d| (*d).to_string())
        .collect()
}

/// Detect risky macOS Mach-O code-signing entitlement keys embedded inside sampled bytes.
pub fn find_macho_risky_entitlements(bytes: &[u8]) -> Vec<&'static str> {
    const RISKY: &[&str] = &[
        "get-task-allow",
        "com.apple.security.cs.allow-unsigned-executable-memory",
        "com.apple.security.cs.disable-library-validation",
        "com.apple.security.cs.allow-dyld-environment-variables",
    ];
    RISKY
        .iter()
        .copied()
        .filter(|k| bytes.windows(k.len()).any(|w| w == k.as_bytes()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspects_pe_overlay_authenticode_header_and_dlls() {
        let mut pe = vec![0u8; 512];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        pe[0x46..0x48].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        pe[0x54..0x56].copy_from_slice(&0xf0u16.to_le_bytes()); // opt header size (PE32+)
        pe[0x58..0x5a].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
                                                                 // Security directory (opt_off + 112 + 32 = 0x58 + 144 = 0xe8)
        pe[0xe8..0xec].copy_from_slice(&0x200u32.to_le_bytes());
        pe[0xec..0xf0].copy_from_slice(&0x40u32.to_le_bytes());
        // Section 0 starts at 0x58 + 0xf0 = 0x148
        pe[0x158..0x15c].copy_from_slice(&0x40u32.to_le_bytes()); // raw_sz
        pe[0x15c..0x160].copy_from_slice(&0x180u32.to_le_bytes()); // raw_ptr (end = 0x1c0)
        pe.extend_from_slice(b"ws2_32.dll kernel32.dll");
        let info = inspect_pe_deep(&pe).unwrap();
        assert!(info.has_authenticode_header);
        assert!(info.overlay_bytes >= 23);
        assert!(info.dll_hints.contains(&"ws2_32.dll".to_string()));
    }

    #[test]
    fn detects_risky_macho_entitlements() {
        let blob = b"<key>com.apple.security.cs.disable-library-validation</key><true/>";
        assert_eq!(
            find_macho_risky_entitlements(blob),
            vec!["com.apple.security.cs.disable-library-validation"]
        );
        assert!(find_macho_risky_entitlements(b"clean plist").is_empty());
    }
}
