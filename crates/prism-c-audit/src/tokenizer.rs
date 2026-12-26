//! Zero-dependency C lexer/tokenizer preserving exact 1-based line numbers.
//!
//! Strips `//` and `/* ... */` comments so string/comment content never causes
//! false positives inside structural C/Linux vulnerability checks.

/// Token kind emitted by [`tokenize`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    Ident(String),
    StringLit(String),
    CharLit,
    Number(String),
    LParen,
    RParen,
    LBrace,
    RBrace,
    Comma,
    Semi,
    Eq,
    EqEq,
    Bang,
    Star,
    Arrow,
    Other(char),
}

/// A single C token with its 1-based source line number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub line: usize,
}

/// Tokenize C/header source code, skipping whitespace and comments.
pub fn tokenize(src: &str) -> Vec<Token> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut out = Vec::new();

    while i < n {
        let b = bytes[i];
        match b {
            b'\n' => {
                line += 1;
                i += 1;
            }
            b' ' | b'\t' | b'\r' | b'\x0c' => {
                i += 1;
            }
            b'/' if i + 1 < n && bytes[i + 1] == b'/' => {
                i += 2;
                while i < n && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < n && bytes[i + 1] == b'*' => {
                i += 2;
                while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    if bytes[i] == b'\n' {
                        line += 1;
                    }
                    i += 1;
                }
                i = (i + 2).min(n);
            }
            b'"' => {
                let start_line = line;
                i += 1;
                let mut lit = String::new();
                while i < n && bytes[i] != b'"' {
                    if bytes[i] == b'\\' && i + 1 < n {
                        if bytes[i + 1] == b'\n' {
                            line += 1;
                        }
                        lit.push(bytes[i + 1] as char);
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'\n' {
                        line += 1;
                    }
                    lit.push(bytes[i] as char);
                    i += 1;
                }
                if i < n {
                    i += 1;
                }
                out.push(Token {
                    kind: TokenKind::StringLit(lit),
                    line: start_line,
                });
            }
            b'\'' => {
                let start_line = line;
                i += 1;
                while i < n && bytes[i] != b'\'' {
                    if bytes[i] == b'\\' && i + 1 < n {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'\n' {
                        line += 1;
                    }
                    i += 1;
                }
                if i < n {
                    i += 1;
                }
                out.push(Token {
                    kind: TokenKind::CharLit,
                    line: start_line,
                });
            }
            b'(' => {
                out.push(Token {
                    kind: TokenKind::LParen,
                    line,
                });
                i += 1;
            }
            b')' => {
                out.push(Token {
                    kind: TokenKind::RParen,
                    line,
                });
                i += 1;
            }
            b'{' => {
                out.push(Token {
                    kind: TokenKind::LBrace,
                    line,
                });
                i += 1;
            }
            b'}' => {
                out.push(Token {
                    kind: TokenKind::RBrace,
                    line,
                });
                i += 1;
            }
            b',' => {
                out.push(Token {
                    kind: TokenKind::Comma,
                    line,
                });
                i += 1;
            }
            b';' => {
                out.push(Token {
                    kind: TokenKind::Semi,
                    line,
                });
                i += 1;
            }
            b'=' if i + 1 < n && bytes[i + 1] == b'=' => {
                out.push(Token {
                    kind: TokenKind::EqEq,
                    line,
                });
                i += 2;
            }
            b'=' => {
                out.push(Token {
                    kind: TokenKind::Eq,
                    line,
                });
                i += 1;
            }
            b'!' => {
                out.push(Token {
                    kind: TokenKind::Bang,
                    line,
                });
                i += 1;
            }
            b'*' => {
                out.push(Token {
                    kind: TokenKind::Star,
                    line,
                });
                i += 1;
            }
            b'-' if i + 1 < n && bytes[i + 1] == b'>' => {
                out.push(Token {
                    kind: TokenKind::Arrow,
                    line,
                });
                i += 2;
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let s = String::from_utf8_lossy(&bytes[start..i]).into_owned();
                out.push(Token {
                    kind: TokenKind::Ident(s),
                    line,
                });
            }
            c if c.is_ascii_digit() => {
                let start = i;
                while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let s = String::from_utf8_lossy(&bytes[start..i]).into_owned();
                out.push(Token {
                    kind: TokenKind::Number(s),
                    line,
                });
            }
            c => {
                out.push(Token {
                    kind: TokenKind::Other(c as char),
                    line,
                });
                i += 1;
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_comments_and_tracks_line_numbers() {
        let code =
            "// strcpy(a, b)\n/* malloc(x * y) */\nchar *s = \"gets(buf)\";\nstrcpy(dst, src);\n";
        let toks = tokenize(code);
        let idents: Vec<(&str, usize)> = toks
            .iter()
            .filter_map(|t| match &t.kind {
                TokenKind::Ident(s) => Some((s.as_str(), t.line)),
                _ => None,
            })
            .collect();
        assert!(idents.contains(&("strcpy", 4)));
        assert!(!idents.iter().any(|(s, l)| *s == "strcpy" && *l == 1));
        assert!(!idents.iter().any(|(s, _)| *s == "malloc"));
        assert!(!idents.iter().any(|(s, _)| *s == "gets"));
    }
}
