//! Structural C / Linux kernel static vulnerability analyzer.
//!
//! Uses a real comment/string-stripping C tokenizer (`tokenizer.rs`) and balanced
//! parenthesis/brace scope tracking to detect 7 classic systems bug classes:
//! 1. `PRISM-C-UNBOUNDED-COPY`: `strcpy`, `strcat`, `sprintf`, `gets`, `vsprintf`.
//! 2. `PRISM-C-ALLOC-OVERFLOW`: multiplication inside `malloc`/`kmalloc`/`kzalloc`/`vmalloc`/`realloc` size argument.
//! 3. `PRISM-C-COPY-USER-UNCHECKED`: `copy_from_user`/`copy_to_user` with unchecked return value.
//! 4. `PRISM-C-DEREF-BEFORE-CHECK`: `ptr->field` used before `if (!ptr)` / `if (ptr == NULL)` in the same function scope.
//! 5. `PRISM-C-CMD-INJECTION`: non-literal first argument to `system()`/`popen()`.
//! 6. `PRISM-C-FORMAT-STRING`: non-literal format argument to `printf`/`fprintf`/`syslog`/`printk`.
//! 7. `PRISM-C-DOUBLE-FREE`: duplicate `free(p)`/`kfree(p)` in the same scope without `p = NULL`.
//! 8. `PRISM-C-UNCHECKED-MALLOC`: `malloc`/`calloc`/`kmalloc`/`kzalloc`/`realloc` assignment without a following NULL check.
//! 9. `PRISM-C-USE-AFTER-FREE`: `ptr->field` dereferenced after `free(ptr)`/`kfree(p)` in the same scope (error-path `return`/`goto` aware).
//! 10. `PRISM-C-TAINT-SINK`: intra-procedural taint propagation from untrusted sources (`getenv`, `recv`, `read`, `fgets`, `copy_from_user`) to dangerous sinks (`system`, `popen`, `printf`, `memcpy` length, `malloc`/`kmalloc`).

pub mod callgraph;
pub mod external;
pub mod tokenizer;

use prism_core::{fingerprint, Category, Confidence, Finding, Severity};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use tokenizer::{tokenize, Token, TokenKind};

const SKIP_DIRS: &[&str] = &[".git", "target", "build", "dist", "node_modules"];
const MAX_C_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Analyze a single C/header source string structurally.
pub fn audit_c_source(rel_path: &str, src: &str) -> Vec<Finding> {
    let toks = tokenize(src);
    let mut out = Vec::new();
    let mut i = 0usize;

    // Scope-tracked maps for deref-before-check, double-free, taint, and bounds checks.
    let mut brace_depth = 0usize;
    let mut derefed: HashMap<String, (usize, usize)> = HashMap::new(); // var -> (line, depth)
    let mut freed: HashMap<String, (usize, usize)> = HashMap::new(); // var -> (line, depth)
    let mut tainted: HashMap<String, (usize, String)> = HashMap::new(); // var -> (depth, source)
    let mut guarded_vars: HashMap<String, usize> = HashMap::new(); // var -> depth
    let mut block_terminated: Vec<bool> = Vec::new();

    while i < toks.len() {
        match &toks[i].kind {
            TokenKind::LBrace => {
                brace_depth += 1;
                block_terminated.push(false);
                i += 1;
                continue;
            }
            TokenKind::RBrace => {
                let ended_with_exit = block_terminated.pop().unwrap_or(false);
                if ended_with_exit {
                    // Error-path block (`if (...) { free(x); return -1; }`) does not leak freed state past `}`.
                    freed.retain(|_, (_, d)| *d < brace_depth);
                }
                derefed.retain(|_, (_, d)| *d < brace_depth);
                tainted.retain(|_, (d, _)| *d < brace_depth);
                guarded_vars.retain(|_, d| *d < brace_depth);
                brace_depth = brace_depth.saturating_sub(1);
                if brace_depth == 0 {
                    derefed.clear();
                    freed.clear();
                    tainted.clear();
                    guarded_vars.clear();
                    block_terminated.clear();
                }
                i += 1;
                continue;
            }
            TokenKind::Ident(kw) if kw == "return" || kw == "goto" => {
                if let Some(last) = block_terminated.last_mut() {
                    *last = true;
                }
            }
            _ => {}
        }

        // Detect `ptr = <expr>` resetting freed tracking and propagating taint.
        if i + 1 < toks.len() && toks[i + 1].kind == TokenKind::Eq {
            if let TokenKind::Ident(var) = &toks[i].kind {
                freed.remove(var);
                if i + 2 < toks.len() {
                    if let TokenKind::Ident(rhs) = &toks[i + 2].kind {
                        if let Some((_, src_name)) = tainted.get(rhs).cloned() {
                            tainted.insert(var.clone(), (brace_depth, src_name));
                        }
                    }
                }
            }
        }

        // Track `var->...` dereferences inside function bodies (and flag use-after-free).
        if brace_depth > 0 && i + 1 < toks.len() && toks[i + 1].kind == TokenKind::Arrow {
            if let TokenKind::Ident(var) = &toks[i].kind {
                if let Some((free_line, _)) = freed.get(var).copied() {
                    if toks[i].line >= free_line {
                        push_finding(
                            &mut out,
                            "PRISM-C-USE-AFTER-FREE",
                            Severity::Critical,
                            Confidence::Medium,
                            &format!("Potential use-after-free of `{}`", var),
                            rel_path,
                            toks[i].line,
                            &format!("{}->... after free at line {}", var, free_line),
                            "Do not dereference pointers after freeing; set `ptr = NULL` on free.",
                        );
                    }
                }
                derefed
                    .entry(var.clone())
                    .or_insert((toks[i].line, brace_depth));
            }
        }

        // Track bounds checks `if (var > ...)` / `if (var < ...)` to reduce alloc-overflow FPs.
        if brace_depth > 0 && matches!(&toks[i].kind, TokenKind::Ident(k) if k == "if") {
            if let Some((lp, rp)) = find_call_parens(&toks, i) {
                let cond = &toks[lp + 1..rp];
                if cond.len() >= 3
                    && matches!(cond[1].kind, TokenKind::Other('>') | TokenKind::Other('<'))
                {
                    if let TokenKind::Ident(v) = &cond[0].kind {
                        guarded_vars.insert(v.clone(), brace_depth);
                    }
                }
                if let Some(checked) = extract_null_check_var(cond) {
                    if let Some((dline, _)) = derefed.get(&checked).copied() {
                        if dline < toks[i].line {
                            push_finding(
                                &mut out,
                                "PRISM-C-DEREF-BEFORE-CHECK",
                                Severity::High,
                                Confidence::Medium,
                                &format!("Pointer `{}` dereferenced before NULL check", checked),
                                rel_path,
                                dline,
                                &format!(
                                    "{}->... (line {}) checked at line {}",
                                    checked, dline, toks[i].line
                                ),
                                "Move the NULL check before any pointer dereference.",
                            );
                            derefed.remove(&checked);
                        }
                    }
                }
            }
        }

        // Function-call rules: `Ident(...)`.
        if let TokenKind::Ident(name) = &toks[i].kind {
            if let Some((lp, rp)) = find_immediate_call(&toks, i) {
                let line = toks[i].line;
                let args = split_args(&toks[lp + 1..rp]);

                match name.as_str() {
                    "strcpy" | "strcat" | "sprintf" | "gets" | "vsprintf" => {
                        push_finding(
                            &mut out,
                            "PRISM-C-UNBOUNDED-COPY",
                            Severity::High,
                            Confidence::High,
                            &format!("Unbounded C copy/format call `{}`", name),
                            rel_path,
                            line,
                            &format!("{}(...)", name),
                            "Use bounded alternatives (`strscpy`, `strncpy`, `snprintf`, `fgets`).",
                        );
                    }
                    "malloc" | "kmalloc" | "kzalloc" | "vmalloc" | "realloc" => {
                        let size_arg = if name == "realloc" {
                            args.get(1)
                        } else {
                            args.first()
                        };
                        if let Some(arg) = size_arg {
                            let has_guard = arg.iter().any(|t| match &t.kind {
                                TokenKind::Ident(v) => guarded_vars.contains_key(v),
                                _ => false,
                            });
                            if has_binary_multiply(arg) && !is_safe_single_sizeof(arg) && !has_guard
                            {
                                push_finding(
                                    &mut out,
                                    "PRISM-C-ALLOC-OVERFLOW",
                                    Severity::High,
                                    Confidence::Medium,
                                    &format!(
                                        "Potential integer overflow in `{}` size expression",
                                        name
                                    ),
                                    rel_path,
                                    line,
                                    &format!("{}(... * ...)", name),
                                    "Use `calloc`, `kmalloc_array`, `kcalloc`, or `array_size()`.",
                                );
                            }
                            if let Some((tvar, tsrc)) = find_tainted_ident(arg, &tainted) {
                                push_finding(
                                    &mut out,
                                    "PRISM-C-TAINT-SINK",
                                    Severity::High,
                                    Confidence::Medium,
                                    &format!(
                                        "Tainted size `{}` (from `{}`) passed to `{}`",
                                        tvar, tsrc, name
                                    ),
                                    rel_path,
                                    line,
                                    &format!("{}({} from {})", name, tvar, tsrc),
                                    "Validate and cap untrusted sizes before allocation.",
                                );
                            }
                        }
                        if let Some(lhs) = assigned_lhs_var(&toks, i) {
                            if !has_null_check_after_stmt(&toks, rp, &lhs) {
                                push_finding(
                                    &mut out,
                                    "PRISM-C-UNCHECKED-MALLOC",
                                    Severity::Medium,
                                    Confidence::Medium,
                                    &format!(
                                        "Return value of `{}` assigned to `{}` without NULL check",
                                        name, lhs
                                    ),
                                    rel_path,
                                    line,
                                    &format!("{} = {}(...)", lhs, name),
                                    "Check `if (!ptr)` (or `if (ptr == NULL)`) immediately after allocation.",
                                );
                            }
                        }
                    }
                    "getenv" => {
                        if let Some(lhs) = assigned_lhs_var(&toks, i) {
                            tainted.insert(lhs, (brace_depth, "getenv".to_string()));
                        }
                    }
                    "fgets" => {
                        if let Some(buf) = args.first().and_then(|a| first_ident(a)) {
                            tainted.insert(buf, (brace_depth, "fgets".to_string()));
                        }
                    }
                    "read" | "recv" => {
                        if let Some(buf) = args.get(1).and_then(|a| first_ident(a)) {
                            tainted.insert(buf, (brace_depth, name.clone()));
                        }
                    }
                    "memcpy" | "memmove" => {
                        if let Some(len_arg) = args.get(2) {
                            if let Some((tvar, tsrc)) = find_tainted_ident(len_arg, &tainted) {
                                push_finding(
                                    &mut out,
                                    "PRISM-C-TAINT-SINK",
                                    Severity::Critical,
                                    Confidence::Medium,
                                    &format!(
                                        "Tainted length `{}` (from `{}`) passed to `{}`",
                                        tvar, tsrc, name
                                    ),
                                    rel_path,
                                    line,
                                    &format!("{}(..., {}, {})", name, tvar, tsrc),
                                    "Bounds-check untrusted length against destination buffer size.",
                                );
                            }
                        }
                    }
                    "copy_from_user" | "copy_to_user" => {
                        if name == "copy_from_user" {
                            if let Some(dst) = args.first().and_then(|a| first_ident(a)) {
                                tainted.insert(dst, (brace_depth, "copy_from_user".to_string()));
                            }
                        }
                        if !is_return_value_checked(&toks, i) {
                            push_finding(
                                &mut out,
                                "PRISM-C-COPY-USER-UNCHECKED",
                                Severity::Critical,
                                Confidence::High,
                                &format!("Unchecked return value from `{}`", name),
                                rel_path,
                                line,
                                &format!("{}(...);", name),
                                "Check `if (copy_from_user(...)) return -EFAULT;` before using data.",
                            );
                        }
                    }
                    "system" | "popen" => {
                        if let Some(first) = args.first() {
                            if !is_only_string_literal(first) {
                                push_finding(
                                    &mut out,
                                    "PRISM-C-CMD-INJECTION",
                                    Severity::Critical,
                                    Confidence::High,
                                    &format!("Non-literal command passed to `{}`", name),
                                    rel_path,
                                    line,
                                    &format!("{}(<dynamic>)", name),
                                    "Avoid shell execution or use `execve` with an explicit argument array.",
                                );
                            }
                        }
                    }
                    "tmpnam" | "tempnam" | "mktemp" => {
                        push_finding(
                            &mut out,
                            "PRISM-C-TEMP-RACE",
                            Severity::High,
                            Confidence::High,
                            &format!("Insecure temporary file creator `{}` (TOCTOU race)", name),
                            rel_path,
                            line,
                            &format!("{}(...)", name),
                            "Use `mkstemp()` or `O_CREAT | O_EXCL` to eliminate symlink/TOCTOU races.",
                        );
                    }
                    "rand" | "srand" => {
                        push_finding(
                            &mut out,
                            "PRISM-C-WEAK-RAND",
                            Severity::Low,
                            Confidence::Medium,
                            &format!("Non-cryptographic PRNG `{}` used", name),
                            rel_path,
                            line,
                            &format!("{}(...)", name),
                            "Use `getrandom()`, `arc4random()`, or OS CSPRNG for security-sensitive values.",
                        );
                    }
                    "printf" | "printk" => {
                        if let Some(first) = args.first() {
                            if !is_only_string_literal(first) {
                                push_finding(
                                    &mut out,
                                    "PRISM-C-FORMAT-STRING",
                                    Severity::High,
                                    Confidence::Medium,
                                    &format!("Non-literal format string passed to `{}`", name),
                                    rel_path,
                                    line,
                                    &format!("{}(<dynamic>)", name),
                                    "Pass a constant format literal (e.g. `printf(\"%s\", msg)`).",
                                );
                            }
                        }
                    }
                    "fprintf" | "syslog" => {
                        if let Some(fmt_arg) = args.get(1) {
                            if !is_only_string_literal(fmt_arg) {
                                push_finding(
                                    &mut out,
                                    "PRISM-C-FORMAT-STRING",
                                    Severity::High,
                                    Confidence::Medium,
                                    &format!("Non-literal format string passed to `{}`", name),
                                    rel_path,
                                    line,
                                    &format!("{}(..., <dynamic>)", name),
                                    "Pass a constant format literal (e.g. `fprintf(fp, \"%s\", msg)`).",
                                );
                            }
                        }
                    }
                    "free" | "kfree" => {
                        if let Some(first) = args.first() {
                            if first.len() == 1 {
                                if let TokenKind::Ident(var) = &first[0].kind {
                                    if let Some((prev_line, _)) = freed.get(var).copied() {
                                        push_finding(
                                            &mut out,
                                            "PRISM-C-DOUBLE-FREE",
                                            Severity::Critical,
                                            Confidence::Medium,
                                            &format!("Potential double free of `{}` via `{}`", var, name),
                                            rel_path,
                                            line,
                                            &format!("{}({}) after line {}", name, var, prev_line),
                                            "Set pointer to NULL after freeing or ensure single ownership.",
                                        );
                                    } else {
                                        freed.insert(var.clone(), (line, brace_depth));
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        i += 1;
    }

    out
}

/// Recursively scan a C/header file or directory (skipping symlinks).
pub fn audit_c_path(target: &Path) -> Result<Vec<Finding>, String> {
    if !target.exists() {
        return Err(format!("target does not exist: {}", target.display()));
    }
    let mut findings = Vec::new();
    let root = if target.is_file() {
        target.parent().unwrap_or(target)
    } else {
        target
    };
    walk_c(root, target, &mut findings);
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file.cmp(&b.file))
    });
    Ok(findings)
}

fn walk_c(root: &Path, path: &Path, out: &mut Vec<Finding>) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_file() {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(ext.as_str(), "c" | "h" | "cc" | "cpp" | "hpp")
            || meta.len() > MAX_C_FILE_BYTES
        {
            return;
        }
        if let Ok(src) = fs::read_to_string(path) {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(path)
                .display()
                .to_string()
                .replace('\\', "/");
            out.extend(audit_c_source(&rel, &src));
        }
        return;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let p = entry.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if ft.is_dir() && SKIP_DIRS.contains(&name) {
            continue;
        }
        walk_c(root, &p, out);
    }
}

fn find_immediate_call(toks: &[Token], idx: usize) -> Option<(usize, usize)> {
    if idx + 1 >= toks.len() || toks[idx + 1].kind != TokenKind::LParen {
        return None;
    }
    let lp = idx + 1;
    let rp = find_matching_rparen(toks, lp)?;
    Some((lp, rp))
}

fn find_call_parens(toks: &[Token], idx: usize) -> Option<(usize, usize)> {
    find_immediate_call(toks, idx)
}

fn find_matching_rparen(toks: &[Token], lp: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (j, tok) in toks.iter().enumerate().skip(lp) {
        match tok.kind {
            TokenKind::LParen => depth += 1,
            TokenKind::RParen => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(j);
                }
            }
            _ => {}
        }
    }
    None
}

fn split_args(slice: &[Token]) -> Vec<&[Token]> {
    let mut args = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    for (j, tok) in slice.iter().enumerate() {
        match tok.kind {
            TokenKind::LParen => depth += 1,
            TokenKind::RParen => depth = depth.saturating_sub(1),
            TokenKind::Comma if depth == 0 => {
                args.push(&slice[start..j]);
                start = j + 1;
            }
            _ => {}
        }
    }
    if start < slice.len() {
        args.push(&slice[start..]);
    }
    args
}

fn is_only_string_literal(arg: &[Token]) -> bool {
    !arg.is_empty()
        && arg
            .iter()
            .all(|t| matches!(t.kind, TokenKind::StringLit(_)))
}

fn has_binary_multiply(arg: &[Token]) -> bool {
    // Distinguish binary `a * b` from unary pointer dereference `*capacity`.
    arg.windows(2).any(|w| {
        w[1].kind == TokenKind::Star
            && matches!(
                w[0].kind,
                TokenKind::Ident(_) | TokenKind::Number(_) | TokenKind::RParen
            )
    })
}

fn first_ident(arg: &[Token]) -> Option<String> {
    arg.iter().find_map(|t| match &t.kind {
        TokenKind::Ident(s) => Some(s.clone()),
        _ => None,
    })
}

fn find_tainted_ident(
    arg: &[Token],
    tainted: &HashMap<String, (usize, String)>,
) -> Option<(String, String)> {
    arg.iter().find_map(|t| match &t.kind {
        TokenKind::Ident(s) => tainted.get(s).map(|(_, src)| (s.clone(), src.clone())),
        _ => None,
    })
}

fn assigned_lhs_var(toks: &[Token], call_idx: usize) -> Option<String> {
    let mut k = call_idx;
    while k > 0 {
        k -= 1;
        if toks[k].kind == TokenKind::Eq {
            if k > 0 {
                if let TokenKind::Ident(v) = &toks[k - 1].kind {
                    return Some(v.clone());
                }
            }
            return None;
        }
        if matches!(
            toks[k].kind,
            TokenKind::Semi | TokenKind::LBrace | TokenKind::RBrace
        ) {
            return None;
        }
    }
    None
}

fn has_null_check_after_stmt(toks: &[Token], rp: usize, var: &str) -> bool {
    let Some(semi_rel) = toks[rp..].iter().position(|t| t.kind == TokenKind::Semi) else {
        return true;
    };
    let next = rp + semi_rel + 1;
    let window = &toks[next..(next + 12).min(toks.len())];
    if window.len() >= 3
        && matches!(&window[0].kind, TokenKind::Ident(s) if s == "if")
        && window[1].kind == TokenKind::LParen
    {
        return window
            .iter()
            .any(|t| matches!(&t.kind, TokenKind::Ident(s) if s == var));
    }
    false
}

fn is_safe_single_sizeof(arg: &[Token]) -> bool {
    // Allow `sizeof(*ptr)` without external multiplication.
    let star_count = arg.iter().filter(|t| t.kind == TokenKind::Star).count();
    star_count == 1
        && arg
            .iter()
            .any(|t| matches!(&t.kind, TokenKind::Ident(s) if s == "sizeof"))
}

fn is_return_value_checked(toks: &[Token], call_idx: usize) -> bool {
    if call_idx == 0 {
        return false;
    }
    let prev = &toks[call_idx - 1].kind;
    matches!(prev, TokenKind::Eq | TokenKind::Bang | TokenKind::LParen)
        || matches!(prev, TokenKind::Ident(s) if s == "return")
}

fn extract_null_check_var(cond: &[Token]) -> Option<String> {
    if cond.len() == 2 && cond[0].kind == TokenKind::Bang {
        if let TokenKind::Ident(v) = &cond[1].kind {
            return Some(v.clone());
        }
    }
    if cond.len() == 3 && cond[1].kind == TokenKind::EqEq {
        if let (TokenKind::Ident(v), TokenKind::Ident(r)) = (&cond[0].kind, &cond[2].kind) {
            if r == "NULL" || r == "nullptr" {
                return Some(v.clone());
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn push_finding(
    out: &mut Vec<Finding>,
    rule_id: &str,
    severity: Severity,
    confidence: Confidence,
    title: &str,
    file: &str,
    line: usize,
    evidence: &str,
    remediation: &str,
) {
    out.push(Finding {
        fingerprint: fingerprint(rule_id, file, line, evidence),
        rule_id: rule_id.to_string(),
        category: Category::Sast,
        severity,
        confidence,
        title: title.to_string(),
        file: file.to_string(),
        line,
        evidence: evidence.to_string(),
        remediation: remediation.to_string(),
    });
}
