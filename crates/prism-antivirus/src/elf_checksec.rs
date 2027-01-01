//! Zero-dependency read-only ELF64 binary hardening inspector (`checksec`).

/// Hardening posture extracted from ELF64 little-endian program headers and symbols.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfChecksec {
    pub pie: bool,
    pub nx: bool,
    /// `"none"`, `"partial"`, or `"full"`.
    pub relro: &'static str,
    pub rwx_segments: usize,
    pub has_rpath: bool,
    pub has_runpath: bool,
    /// Heuristic: `true` if `__stack_chk_fail` symbol reference appears in the sampled bytes.
    pub canary_hint: bool,
}

impl ElfChecksec {
    pub fn summary(&self) -> String {
        format!(
            "PIE={} NX={} RELRO={} RWX_segments={} RPATH={} RUNPATH={} canary_hint={}",
            self.pie,
            self.nx,
            self.relro,
            self.rwx_segments,
            self.has_rpath,
            self.has_runpath,
            self.canary_hint
        )
    }
}

const ET_DYN: u16 = 3;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const PF_X: u32 = 0x1;
const PF_W: u32 = 0x2;
const DT_NULL: u64 = 0;
const DT_RPATH: u64 = 15;
const DT_BIND_NOW: u64 = 24;
const DT_RUNPATH: u64 = 29;
const DT_FLAGS: u64 = 30;
const DF_BIND_NOW: u64 = 0x8;

/// Inspect an ELF64 little-endian binary buffer for exploit-mitigation flags.
pub fn analyze_elf64_checksec(bytes: &[u8]) -> Option<ElfChecksec> {
    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" || bytes[4] != 2 || bytes[5] != 1 {
        return None;
    }

    let e_type = u16::from_le_bytes([bytes[16], bytes[17]]);
    let e_phoff = u64::from_le_bytes(bytes[32..40].try_into().ok()?) as usize;
    let e_phentsize = u16::from_le_bytes([bytes[54], bytes[55]]) as usize;
    let e_phnum = u16::from_le_bytes([bytes[56], bytes[57]]) as usize;

    let pie = e_type == ET_DYN;
    let mut nx = false;
    let mut has_relro = false;
    let mut bind_now = false;
    let mut has_rpath = false;
    let mut has_runpath = false;
    let mut rwx_segments = 0usize;

    if e_phentsize >= 56 && e_phnum <= 256 {
        for i in 0..e_phnum {
            let off = e_phoff.saturating_add(i.saturating_mul(e_phentsize));
            if off + 56 > bytes.len() {
                break;
            }
            let p_type = u32::from_le_bytes(bytes[off..off + 4].try_into().ok()?);
            let p_flags = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().ok()?);
            let p_offset = u64::from_le_bytes(bytes[off + 8..off + 16].try_into().ok()?) as usize;
            let p_filesz = u64::from_le_bytes(bytes[off + 32..off + 40].try_into().ok()?) as usize;

            if p_type == PT_LOAD && (p_flags & PF_W != 0) && (p_flags & PF_X != 0) {
                rwx_segments += 1;
            } else if p_type == PT_GNU_STACK {
                nx = (p_flags & PF_X) == 0;
            } else if p_type == PT_GNU_RELRO {
                has_relro = true;
            } else if p_type == PT_DYNAMIC && p_offset < bytes.len() {
                let end = p_offset.saturating_add(p_filesz).min(bytes.len());
                let mut cur = p_offset;
                while cur + 16 <= end {
                    let tag = u64::from_le_bytes(bytes[cur..cur + 8].try_into().ok()?);
                    let val = u64::from_le_bytes(bytes[cur + 8..cur + 16].try_into().ok()?);
                    if tag == DT_NULL {
                        break;
                    }
                    if tag == DT_BIND_NOW || (tag == DT_FLAGS && (val & DF_BIND_NOW) != 0) {
                        bind_now = true;
                    } else if tag == DT_RPATH {
                        has_rpath = true;
                    } else if tag == DT_RUNPATH {
                        has_runpath = true;
                    }
                    cur += 16;
                }
            }
        }
    }

    let relro = if has_relro && bind_now {
        "full"
    } else if has_relro {
        "partial"
    } else {
        "none"
    };

    let canary_hint = bytes
        .windows(b"__stack_chk_fail".len())
        .any(|w| w == b"__stack_chk_fail");

    Some(ElfChecksec {
        pie,
        nx,
        relro,
        rwx_segments,
        has_rpath,
        has_runpath,
        canary_hint,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_elf64(
        e_type: u16,
        stack_flags: u32,
        with_relro: bool,
        rwx: bool,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 256];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // 64-bit
        buf[5] = 1; // LE
        buf[16..18].copy_from_slice(&e_type.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&3u16.to_le_bytes()); // e_phnum

        // ph0: PT_GNU_STACK
        buf[64..68].copy_from_slice(&PT_GNU_STACK.to_le_bytes());
        buf[68..72].copy_from_slice(&stack_flags.to_le_bytes());

        // ph1: PT_GNU_RELRO or PT_NULL
        let relro_type = if with_relro { PT_GNU_RELRO } else { 0 };
        buf[120..124].copy_from_slice(&relro_type.to_le_bytes());

        // ph2: PT_LOAD (optionally RWX)
        buf[176..180].copy_from_slice(&PT_LOAD.to_le_bytes());
        let load_flags = if rwx { PF_W | PF_X | 4 } else { 4 | PF_X };
        buf[180..184].copy_from_slice(&load_flags.to_le_bytes());

        buf.extend_from_slice(b"__stack_chk_fail");
        buf
    }

    #[test]
    fn reports_hardened_and_weak_elf64_posture() {
        let good = build_synthetic_elf64(ET_DYN, 6, true, false);
        let rep = analyze_elf64_checksec(&good).unwrap();
        assert!(rep.pie);
        assert!(rep.nx);
        assert_eq!(rep.relro, "partial");
        assert_eq!(rep.rwx_segments, 0);
        assert!(rep.canary_hint);

        let weak = build_synthetic_elf64(2, 7, false, true);
        let wrep = analyze_elf64_checksec(&weak).unwrap();
        assert!(!wrep.pie);
        assert!(!wrep.nx);
        assert_eq!(wrep.relro, "none");
        assert_eq!(wrep.rwx_segments, 1);
    }
}
