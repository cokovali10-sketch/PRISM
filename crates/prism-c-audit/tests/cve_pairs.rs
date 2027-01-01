//! Differential CVE-style test suite verifying PRISM's structural C/Linux analyzer
//! catches vulnerable patterns AND stays silent on the patched/fixed versions.

use prism_c_audit::audit_c_source;
use std::collections::HashSet;

fn rule_ids(code: &str) -> HashSet<String> {
    audit_c_source("sample.c", code)
        .into_iter()
        .map(|f| f.rule_id)
        .collect()
}

#[test]
fn copy_from_user_unchecked_vs_checked() {
    let vuln = "int ioctl_handler(void *dst, void __user *src, size_t n) {\n    copy_from_user(dst, src, n);\n    return 0;\n}\n";
    let fixed = "int ioctl_handler(void *dst, void __user *src, size_t n) {\n    if (copy_from_user(dst, src, n))\n        return -EFAULT;\n    return 0;\n}\n";
    assert!(rule_ids(vuln).contains("PRISM-C-COPY-USER-UNCHECKED"));
    assert!(!rule_ids(fixed).contains("PRISM-C-COPY-USER-UNCHECKED"));
}

#[test]
fn kmalloc_overflow_vs_kmalloc_array() {
    let vuln = "void *alloc_objs(size_t count) {\n    return kmalloc(count * sizeof(*obj), GFP_KERNEL);\n}\n";
    let fixed = "void *alloc_objs(size_t count) {\n    return kmalloc_array(count, sizeof(*obj), GFP_KERNEL);\n}\n";
    assert!(rule_ids(vuln).contains("PRISM-C-ALLOC-OVERFLOW"));
    assert!(!rule_ids(fixed).contains("PRISM-C-ALLOC-OVERFLOW"));
}

#[test]
fn deref_before_null_check_vs_safe_check() {
    let vuln = "int start_dev(struct dev *d) {\n    d->ops->start(d);\n    if (!d)\n        return -ENODEV;\n    return 0;\n}\n";
    let fixed = "int start_dev(struct dev *d) {\n    if (!d)\n        return -ENODEV;\n    d->ops->start(d);\n    return 0;\n}\n";
    assert!(rule_ids(vuln).contains("PRISM-C-DEREF-BEFORE-CHECK"));
    assert!(!rule_ids(fixed).contains("PRISM-C-DEREF-BEFORE-CHECK"));
}

#[test]
fn unbounded_strcpy_vs_strscpy() {
    let vuln = "void copy_name(char *dst, const char *src) {\n    strcpy(dst, src);\n}\n";
    let fixed =
        "void copy_name(char *dst, const char *src, size_t sz) {\n    strscpy(dst, src, sz);\n}\n";
    assert!(rule_ids(vuln).contains("PRISM-C-UNBOUNDED-COPY"));
    assert!(!rule_ids(fixed).contains("PRISM-C-UNBOUNDED-COPY"));
}

#[test]
fn cmd_injection_dynamic_vs_constant() {
    let vuln = "int run(const char *cmd) {\n    return system(cmd);\n}\n";
    let fixed = "int run(void) {\n    return system(\"/bin/ls\");\n}\n";
    assert!(rule_ids(vuln).contains("PRISM-C-CMD-INJECTION"));
    assert!(!rule_ids(fixed).contains("PRISM-C-CMD-INJECTION"));
}

#[test]
fn format_string_dynamic_vs_constant() {
    let vuln = "void log_msg(const char *msg) {\n    printf(msg);\n}\n";
    let fixed = "void log_msg(const char *msg) {\n    printf(\"%s\", msg);\n}\n";
    assert!(rule_ids(vuln).contains("PRISM-C-FORMAT-STRING"));
    assert!(!rule_ids(fixed).contains("PRISM-C-FORMAT-STRING"));
}

#[test]
fn double_free_vs_null_after_free() {
    let vuln = "void drop(void *skb) {\n    kfree(skb);\n    kfree(skb);\n}\n";
    let fixed = "void drop(void *skb) {\n    kfree(skb);\n    skb = NULL;\n    kfree(skb);\n}\n";
    assert!(rule_ids(vuln).contains("PRISM-C-DOUBLE-FREE"));
    assert!(!rule_ids(fixed).contains("PRISM-C-DOUBLE-FREE"));
}

#[test]
fn unary_deref_in_realloc_is_not_multiplication() {
    let safe = "void grow(char **buf, size_t *cap) {\n    char *g = realloc(*buf, *cap);\n    if (g) *buf = g;\n}\n";
    assert!(!rule_ids(safe).contains("PRISM-C-ALLOC-OVERFLOW"));
}

#[test]
fn unchecked_malloc_vs_checked_malloc() {
    let vuln = "void f(size_t n) {\n    char *buf = malloc(n);\n    buf[0] = 0;\n}\n";
    let fixed = "void f(size_t n) {\n    char *buf = malloc(n);\n    if (!buf) return;\n    buf[0] = 0;\n}\n";
    assert!(rule_ids(vuln).contains("PRISM-C-UNCHECKED-MALLOC"));
    assert!(!rule_ids(fixed).contains("PRISM-C-UNCHECKED-MALLOC"));
}

#[test]
fn use_after_free_vs_null_after_free() {
    let vuln = "void f(struct obj *p) {\n    kfree(p);\n    p->count++;\n}\n";
    let fixed = "void f(struct obj *p) {\n    p->count++;\n    kfree(p);\n    p = NULL;\n}\n";
    assert!(rule_ids(vuln).contains("PRISM-C-USE-AFTER-FREE"));
    assert!(!rule_ids(fixed).contains("PRISM-C-USE-AFTER-FREE"));
}

#[test]
fn reassigned_pointer_is_not_double_free() {
    let safe = "void test_reuse(void) {\n    void *p = malloc(8);\n    free(p);\n    p = malloc(16);\n    free(p);\n}\n";
    assert!(!rule_ids(safe).contains("PRISM-C-DOUBLE-FREE"));
}

#[test]
fn taint_from_copy_from_user_and_error_path_free() {
    let vuln = "void *h(size_t *sz, void __user *u) {\n    copy_from_user(sz, u, sizeof(*sz));\n    return kmalloc(sz, GFP_KERNEL);\n}\n";
    assert!(rule_ids(vuln).contains("PRISM-C-TAINT-SINK"));

    let gzlib_pattern = "void *open_gz(struct s *state) {\n    if (!state) {\n        free(state);\n        return NULL;\n    }\n    state->fd = 1;\n    return state;\n}\n";
    assert!(!rule_ids(gzlib_pattern).contains("PRISM-C-USE-AFTER-FREE"));
}

#[test]
fn bounds_checked_capacity_suppresses_alloc_overflow() {
    let safe = "void *grow(void *p, size_t cap) {\n    if (cap > 1024)\n        return NULL;\n    return realloc(p, cap * sizeof(int));\n}\n";
    assert!(!rule_ids(safe).contains("PRISM-C-ALLOC-OVERFLOW"));
}

#[test]
fn error_path_goto_cleanup_does_not_trigger_uaf() {
    let code = r#"
void process(int ok) {
    char *buf = malloc(64);
    if (!buf) return;
    if (!ok) {
        free(buf);
        goto err;
    }
    buf[0] = 'x';
    free(buf);
    buf = NULL;
err:
    return;
}
"#;
    let hits = audit_c_source("goto_uaf.c", code);
    assert!(
        !hits.iter().any(|f| f.rule_id == "PRISM-C-USE-AFTER-FREE"),
        "unexpected UAF on goto error path: {:?}",
        hits
    );
}

#[test]
fn checked_realloc_does_not_trigger_unchecked_malloc() {
    let code = r#"
int grow(void **ptr, size_t n) {
    if (n > 1024) return -1;
    void *tmp = realloc(*ptr, n * 8);
    if (!tmp) return -1;
    *ptr = tmp;
    return 0;
}
"#;
    let hits = audit_c_source("grow.c", code);
    assert!(
        !hits.iter().any(|f| f.rule_id == "PRISM-C-UNCHECKED-MALLOC"),
        "unexpected unchecked malloc: {:?}",
        hits
    );
    assert!(
        !hits.iter().any(|f| f.rule_id == "PRISM-C-ALLOC-OVERFLOW"),
        "unexpected alloc overflow on guarded n: {:?}",
        hits
    );
}

#[test]
fn call_graph_clean_files_produce_no_taint_paths() {
    let f1 = "void reader(char *b) { read(0, b, 16); log_msg(b); }\n";
    let f2 = "void log_msg(const char *s) { (void)s; }\n";
    let cg = prism_c_audit::callgraph::build_call_graph(&[("a.c", f1), ("b.c", f2)]);
    assert!(cg.taint_paths.is_empty());
}

#[test]
fn insecure_temp_file_and_weak_rand_vs_mkstemp() {
    let vuln = "void f() { char *p = tmpnam(NULL); int r = rand(); (void)p; (void)r; }\n";
    let fixed = "void f() { char tpl[] = \"/tmp/xXXXXXX\"; int fd = mkstemp(tpl); (void)fd; }\n";
    let v_hits = audit_c_source("v.c", vuln);
    let f_hits = audit_c_source("f.c", fixed);
    assert!(v_hits.iter().any(|h| h.rule_id == "PRISM-C-TEMP-RACE"));
    assert!(v_hits.iter().any(|h| h.rule_id == "PRISM-C-WEAK-RAND"));
    assert!(f_hits.is_empty());
}
