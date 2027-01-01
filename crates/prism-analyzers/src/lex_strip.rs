//! Lightweight line-number-preserving comment stripper for Python, JS/TS, Go, Shell, and YAML.
//!
//! Removes comments while respecting string literals so commented-out examples do not
//! trigger false-positive SAST/secret/config findings.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommentStyle {
    Hash,
    Slash,
}

/// Detect the comment style for a normalized file name, if supported.
pub fn comment_style_for_file(file_name: &str) -> Option<CommentStyle> {
    let lower = file_name.to_ascii_lowercase();
    if lower.ends_with(".py")
        || lower.ends_with(".sh")
        || lower.ends_with(".bash")
        || lower.ends_with(".yaml")
        || lower.ends_with(".yml")
        || lower.ends_with(".toml")
    {
        Some(CommentStyle::Hash)
    } else if lower.ends_with(".js")
        || lower.ends_with(".jsx")
        || lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
        || lower.ends_with(".go")
        || lower.ends_with(".java")
        || lower.ends_with(".kt")
        || lower.ends_with(".c")
        || lower.ends_with(".h")
        || lower.ends_with(".cpp")
        || lower.ends_with(".cc")
        || lower.ends_with(".hpp")
    {
        Some(CommentStyle::Slash)
    } else {
        None
    }
}

/// Strip comments while preserving exact line count (`\n` positions never shift).
pub fn strip_comments_preserve_lines(content: &str, style: CommentStyle) -> String {
    let bytes = content.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_block = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_block {
            if b == b'\n' {
                out.push(b'\n');
            }
            if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                in_block = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if in_single {
            out.push(b);
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(bytes[i + 1]);
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            out.push(b);
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(bytes[i + 1]);
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }

        if style == CommentStyle::Hash && b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if style == CommentStyle::Slash && b == b'/' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'/' {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if bytes[i + 1] == b'*' {
                in_block = true;
                i += 2;
                continue;
            }
        }

        if b == b'\'' {
            in_single = true;
        } else if b == b'"' {
            in_double = true;
        }
        out.push(b);
        i += 1;
    }

    String::from_utf8(out).unwrap_or_else(|_| content.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_python_hash_comments_and_keeps_strings_and_lines() {
        let src = "url = \"https://a#b\"\n# eval(user_input)\nx = eval(real)\n";
        let out = strip_comments_preserve_lines(src, CommentStyle::Hash);
        assert!(out.contains("\"https://a#b\""));
        assert!(!out.contains("eval(user_input)"));
        assert!(out.contains("x = eval(real)"));
        assert_eq!(src.lines().count(), out.lines().count());
    }

    #[test]
    fn strips_js_line_and_block_comments_and_preserves_line_numbers() {
        let src = "const a = 'http://x//y';\n/*\nsecret = 1\n*/\nrun();\n";
        let out = strip_comments_preserve_lines(src, CommentStyle::Slash);
        assert!(out.contains("'http://x//y'"));
        assert!(!out.contains("secret = 1"));
        assert_eq!(out.lines().nth(4), Some("run();"));
    }
}
