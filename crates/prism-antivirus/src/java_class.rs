//! Zero-dependency read-only JVM `.class` bytecode metadata & indicator inspector.
//!
//! Safely parses Java class headers (`0xCAFEBABE`), version numbers, and the
//! UTF-8 constant pool **without executing bytecode**. Flags high-risk runtime
//! API references commonly seen in malicious mods, trojans, or deserialization sinks
//! (e.g., `ProcessBuilder`, `Runtime.exec`, `ObjectInputStream`, `ScriptEngine`).

/// Summary of a statically inspected JVM `.class` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JavaClassReport {
    pub major_version: u16,
    pub minor_version: u16,
    pub java_release: &'static str,
    pub constant_pool_entries: u16,
    pub utf8_strings: usize,
    pub suspicious_apis: Vec<String>,
}

const RISKY_JVM_PATTERNS: &[(&str, &str)] = &[
    ("java/lang/Runtime", "Process execution API (Runtime)"),
    (
        "java/lang/ProcessBuilder",
        "Process execution API (ProcessBuilder)",
    ),
    (
        "java/io/ObjectInputStream",
        "Java deserialization API (ObjectInputStream)",
    ),
    (
        "javax/script/ScriptEngine",
        "Dynamic script execution (ScriptEngine)",
    ),
    (
        "java/net/URLClassLoader",
        "Dynamic remote class loading (URLClassLoader)",
    ),
    ("defineClass", "Dynamic bytecode definition (defineClass)"),
    (
        "javax/crypto/Cipher",
        "Cryptographic cipher usage (review for packing/exfil)",
    ),
];

/// Map JVM class major version number to human-readable Java release.
pub fn jvm_release_name(major: u16) -> &'static str {
    match major {
        45..=48 => "Java 1.1–1.4",
        49 => "Java 5",
        50 => "Java 6",
        51 => "Java 7",
        52 => "Java 8",
        55 => "Java 11",
        61 => "Java 17",
        65 => "Java 21",
        66..=70 => "Java 22+",
        _ => "Unknown JVM",
    }
}

/// Inspect a raw JVM `.class` byte slice statically and safely.
///
/// Returns `None` if bytes do not begin with the `0xCAFEBABE` class magic or are truncated.
pub fn inspect_java_class(bytes: &[u8]) -> Option<JavaClassReport> {
    if bytes.len() < 10 || &bytes[0..4] != b"\xCA\xFE\xBA\xBE" {
        return None;
    }
    let minor_version = u16::from_be_bytes([bytes[4], bytes[5]]);
    let major_version = u16::from_be_bytes([bytes[6], bytes[7]]);
    let cp_count = u16::from_be_bytes([bytes[8], bytes[9]]);

    let mut pos = 10usize;
    let mut idx = 1u16;
    let mut utf8_strings = 0usize;
    let mut hits: Vec<String> = Vec::new();

    while idx < cp_count && pos < bytes.len() {
        let tag = bytes[pos];
        pos += 1;
        match tag {
            // CONSTANT_Utf8
            1 => {
                if pos + 2 > bytes.len() {
                    break;
                }
                let len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
                pos += 2;
                if pos + len > bytes.len() {
                    break;
                }
                utf8_strings += 1;
                let text = String::from_utf8_lossy(&bytes[pos..pos + len]);
                for &(needle, desc) in RISKY_JVM_PATTERNS {
                    if text.contains(needle) {
                        let label = format!("{} ({})", needle, desc);
                        if !hits.contains(&label) {
                            hits.push(label);
                        }
                    }
                }
                pos += len;
            }
            // 4-byte fixed entries: Integer, Float, Fieldref, Methodref, InterfaceMethodref, NameAndType, Dynamic, InvokeDynamic
            3 | 4 | 9 | 10 | 11 | 12 | 17 | 18 => pos = pos.saturating_add(4),
            // 8-byte fixed entries: Long, Double (occupy 2 constant pool slots)
            5 | 6 => {
                pos = pos.saturating_add(8);
                idx = idx.saturating_add(1);
            }
            // 2-byte fixed entries: Class, String, MethodType, Module, Package
            7 | 8 | 16 | 19 | 20 => pos = pos.saturating_add(2),
            // MethodHandle (3 bytes)
            15 => pos = pos.saturating_add(3),
            // Unknown / malformed tag: stop safely instead of panicking.
            _ => break,
        }
        idx = idx.saturating_add(1);
    }

    Some(JavaClassReport {
        major_version,
        minor_version,
        java_release: jvm_release_name(major_version),
        constant_pool_entries: cp_count,
        utf8_strings,
        suspicious_apis: hits,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_class_with_utf8(major: u16, strings: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"\xCA\xFE\xBA\xBE");
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&major.to_be_bytes());
        out.extend_from_slice(&((strings.len() as u16) + 1).to_be_bytes());
        for s in strings {
            out.push(1);
            out.extend_from_slice(&(s.len() as u16).to_be_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        out
    }

    #[test]
    fn detects_risky_jvm_apis_in_constant_pool() {
        let raw =
            make_class_with_utf8(65, &["com/example/Mod", "java/lang/ProcessBuilder", "exec"]);
        let rep = inspect_java_class(&raw).unwrap();
        assert_eq!(rep.java_release, "Java 21");
        assert_eq!(rep.utf8_strings, 3);
        assert!(rep
            .suspicious_apis
            .iter()
            .any(|s| s.contains("ProcessBuilder")));
    }

    #[test]
    fn returns_none_for_non_class_bytes() {
        assert!(inspect_java_class(b"MZ\x90\x00\x03\x00\x00\x00\x04\x00").is_none());
    }
}
