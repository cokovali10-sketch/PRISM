use prism_core::now_unix_ms;
use prism_engine::{scan_target_out_of_core, OutOfCoreOptions};
use std::fs;

#[test]
fn cold_warm_modify_delete_add_version_and_corrupt_index_match_full_scan() {
    let dir = std::env::temp_dir().join(format!("prism_inc_eq_{}", now_unix_ms()));
    fs::create_dir_all(&dir).unwrap();
    let idx_path = dir.join("prism.idx");

    let f_clean = dir.join("clean.py");
    let f_vuln = dir.join("vuln.py");
    fs::write(&f_clean, "def ok():\n    return 1\n").unwrap();
    fs::write(
        &f_vuln,
        "import subprocess\nsubprocess.run(cmd, shell=True)\n",
    )
    .unwrap();

    let opts = OutOfCoreOptions {
        preset: "full",
        exclude_tests: false,
        max_file_bytes: 2 * 1024 * 1024,
        version: "11.1.0",
        index_path: Some(&idx_path),
        checkpoint_path: None,
        resume: false,
        stream_large: false,
    };

    // 1. Cold scan
    let (cold, cold_st) = scan_target_out_of_core(&dir, &opts).unwrap();
    assert_eq!(cold_st.files_skipped_unchanged, 0);
    assert_eq!(cold.summary.files_scanned, 2);
    assert!(!cold.findings.is_empty());

    // 2. Warm scan MUST match cold scan identically
    let (warm, warm_st) = scan_target_out_of_core(&dir, &opts).unwrap();
    assert_eq!(warm_st.files_skipped_unchanged, 2);
    assert_eq!(cold.summary, warm.summary);
    assert_eq!(cold.findings, warm.findings);

    // 3. No leftover temp index files after atomic commit
    let has_tmp = fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().contains(".tmp."));
    assert!(!has_tmp, "stale temp index file left behind");

    // 4. Modify vulnerable file -> findings cleared
    fs::write(&f_vuln, "def fixed():\n    return 42\n").unwrap();
    let (after_fix, _) = scan_target_out_of_core(&dir, &opts).unwrap();
    assert_eq!(after_fix.summary.files_scanned, 2);
    assert_eq!(after_fix.summary.total_findings, 0);
    assert_eq!(after_fix.summary.security_score, 100);

    // 5. Add new file with issue -> picked up alongside cached clean files
    let f_new = dir.join("added.py");
    fs::write(&f_new, "x = eval(user_input)\n").unwrap();
    let (after_add, add_st) = scan_target_out_of_core(&dir, &opts).unwrap();
    assert_eq!(after_add.summary.files_scanned, 3);
    assert_eq!(add_st.files_skipped_unchanged, 2);
    assert_eq!(after_add.summary.total_findings, 1);

    // 6. Delete added file -> pruned cleanly from report & index
    fs::remove_file(&f_new).unwrap();
    let (after_del, _) = scan_target_out_of_core(&dir, &opts).unwrap();
    assert_eq!(after_del.summary.files_scanned, 2);
    assert_eq!(after_del.summary.total_findings, 0);

    // 7. Change version -> invalidates cache and forces full rescan
    let opts_new_ver = OutOfCoreOptions {
        version: "11.2.0",
        ..opts
    };
    let (ver_rep, ver_st) = scan_target_out_of_core(&dir, &opts_new_ver).unwrap();
    assert_eq!(ver_st.files_skipped_unchanged, 0);
    assert_eq!(ver_rep.summary.files_scanned, 2);

    // 8. Corrupt index -> safely rejected and rebuilt cleanly
    fs::write(&idx_path, "corrupted garbage bytes\n").unwrap();
    let (rec_rep, rec_st) = scan_target_out_of_core(&dir, &opts_new_ver).unwrap();
    assert_eq!(rec_st.files_skipped_unchanged, 0);
    assert_eq!(rec_rep.summary.files_scanned, 2);
    assert_eq!(rec_rep.summary.total_findings, 0);

    let _ = fs::remove_dir_all(&dir);
}
