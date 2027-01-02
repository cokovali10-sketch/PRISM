//! Zero-dependency read-only embedded-format magic carver (Binwalk-style).
//!
//! Scans raw binary buffers for embedded archives, filesystems, executables, and
//! private-key markers at non-zero offsets without extracting anything to disk.

/// An embedded format signature discovered inside a larger binary buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarvedRegion {
    pub offset: usize,
    pub format: &'static str,
    pub note: &'static str,
}

const MAX_CARVED: usize = 32;

/// Scan `bytes` for embedded signatures starting past offset 0 (which `parse_binary_header` handles).
pub fn scan_embedded_regions(bytes: &[u8]) -> Vec<CarvedRegion> {
    if bytes.len() < 16 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut i = 1usize;
    while i + 8 <= bytes.len() && out.len() < MAX_CARVED {
        let win = &bytes[i..];
        if win.starts_with(b"hsqs") || win.starts_with(b"sqsh") {
            push_region(
                &mut out,
                i,
                "SquashFS",
                "Embedded SquashFS filesystem signature",
            );
            i += 4;
            continue;
        }
        if win.starts_with(b"\x27\x05\x19\x56") {
            push_region(
                &mut out,
                i,
                "uImage",
                "Embedded U-Boot firmware kernel image",
            );
            i += 4;
            continue;
        }
        if win.starts_with(b"\x45\x3d\xcd\x28") {
            push_region(
                &mut out,
                i,
                "cramfs",
                "Embedded cramfs filesystem signature",
            );
            i += 4;
            continue;
        }
        if win.starts_with(b"070701") || win.starts_with(b"070702") {
            push_region(
                &mut out,
                i,
                "cpio",
                "Embedded cpio archive/initramfs header",
            );
            i += 6;
            continue;
        }
        if win.starts_with(b"\xfd7zXZ\x00") {
            push_region(&mut out, i, "XZ", "Embedded XZ compressed stream");
            i += 6;
            continue;
        }
        if win.starts_with(b"\x1f\x8b\x08") && i + 10 <= bytes.len() && bytes[i + 3] <= 0x1f {
            push_region(
                &mut out,
                i,
                "gzip",
                "Embedded gzip compressed stream header",
            );
            i += 4;
            continue;
        }
        if win.starts_with(b"\x7fELF")
            && i + 20 <= bytes.len()
            && (bytes[i + 4] == 1 || bytes[i + 4] == 2)
            && (bytes[i + 5] == 1 || bytes[i + 5] == 2)
        {
            push_region(&mut out, i, "ELF", "Embedded ELF executable inside binary");
            i += 4;
            continue;
        }
        if win.starts_with(b"PK\x03\x04") && i + 30 <= bytes.len() {
            push_region(
                &mut out,
                i,
                "ZIP/JAR/APK",
                "Embedded ZIP container inside binary",
            );
            i += 4;
            continue;
        }
        if win.starts_with(b"-----BEGIN ") {
            let end = (i + 64).min(bytes.len());
            let tail = &bytes[i..end];
            if tail.windows(16).any(|w| w == b"PRIVATE KEY-----") {
                push_region(
                    &mut out,
                    i,
                    "PEM-KEY",
                    "Embedded private key marker (redacted)",
                );
                i += 16;
                continue;
            }
        }
        i += 1;
    }

    out
}

fn push_region(
    out: &mut Vec<CarvedRegion>,
    offset: usize,
    format: &'static str,
    note: &'static str,
) {
    if out.len() < MAX_CARVED && !out.iter().any(|r| r.offset == offset) {
        out.push(CarvedRegion {
            offset,
            format,
            note,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_embedded_squashfs_xz_elf_and_pem_without_extracting() {
        let mut blob = vec![0xAAu8; 64];
        blob.extend_from_slice(b"hsqs\x00\x00\x00\x00");
        blob.extend_from_slice(&[0u8; 16]);
        blob.extend_from_slice(b"\xfd7zXZ\x00\x00\x00");
        blob.extend_from_slice(&[0u8; 16]);
        let mut elf = vec![0u8; 24];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        blob.extend_from_slice(&elf);
        blob.extend_from_slice(&[0u8; 16]);
        blob.extend_from_slice(b"-----BEGIN PRIVATE KEY-----");
        blob.extend_from_slice(&[0u8; 8]);
        blob.extend_from_slice(b"\x27\x05\x19\x56\x00\x00\x00\x00");
        blob.extend_from_slice(b"0707010000");

        let hits = scan_embedded_regions(&blob);
        let fmts: Vec<&str> = hits.iter().map(|h| h.format).collect();
        assert!(fmts.contains(&"SquashFS"));
        assert!(fmts.contains(&"XZ"));
        assert!(fmts.contains(&"ELF"));
        assert!(fmts.contains(&"PEM-KEY"));
        assert!(fmts.contains(&"uImage"));
        assert!(fmts.contains(&"cpio"));
    }

    #[test]
    fn ignores_plain_text_buffer() {
        let txt = b"hello world, this is ordinary source code without embedded firmware\n";
        assert!(scan_embedded_regions(txt).is_empty());
    }
}
