//! End-to-end integration tests invoking the compiled `prism` CLI binary.

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

fn prism_bin() -> &'static str {
    env!("CARGO_BIN_EXE_prism")
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::env::temp_dir().join(format!("prism_int_{}_{}", tag, ts));
    fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn doctor_reports_healthy_and_json_fields() {
    let out = Command::new(prism_bin())
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"status\":\"healthy\""));
    assert!(stdout.contains("\"math_self_test\":true"));
    assert!(stdout.contains("\"mcp_self_test\":true"));
}

#[test]
fn scan_distinguishes_clean_and_vulnerable_fixtures() {
    let clean = temp_dir("clean");
    fs::write(clean.join("main.py"), "def add(a, b):\n    return a + b\n").unwrap();
    let out_clean = Command::new(prism_bin())
        .args(["scan", clean.to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();
    assert!(out_clean.status.success());
    assert!(String::from_utf8_lossy(&out_clean.stdout).contains("\"score\":100"));

    let vuln = temp_dir("vuln");
    fs::write(vuln.join("bad.py"), "subprocess.run(cmd, shell=True)\n").unwrap();
    let out_vuln = Command::new(prism_bin())
        .args(["scan", vuln.to_str().unwrap(), "--format", "sarif"])
        .output()
        .unwrap();
    assert_eq!(out_vuln.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out_vuln.stdout).contains("PRISM-SAST-SHELL"));

    let _ = fs::remove_dir_all(&clean);
    let _ = fs::remove_dir_all(&vuln);
}

#[test]
fn av_storage_and_correlate_commands_work_end_to_end() {
    let dir = temp_dir("combo");
    let susp = dir.join("drop.ps1");
    fs::write(&susp, b"powershell.exe -EncodedCommand SQBFAFgA\n").unwrap();
    fs::write(dir.join("dup1.log"), b"ERROR boom\n").unwrap();
    fs::write(dir.join("dup2.log"), b"ERROR boom\n").unwrap();
    fs::write(dir.join("app.py"), "eval(user_input)\n").unwrap();

    let av = Command::new(prism_bin())
        .args(["av", susp.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        av.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&av.stderr)
    );
    assert!(String::from_utf8_lossy(&av.stdout).contains("suspicious"));

    let stor = Command::new(prism_bin())
        .args(["storage", dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(stor.status.success());
    let stor_out = String::from_utf8_lossy(&stor.stdout);
    assert!(stor_out.contains("\"read_only\":true"));
    assert!(stor_out.contains("\"duplicate_groups\":1"));

    let corr = Command::new(prism_bin())
        .args(["correlate", dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(corr.status.success());
    assert!(String::from_utf8_lossy(&corr.stdout).contains("PRISM-SAST-EVAL"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mcp_stdio_handles_health_check_and_tools_list() {
    let mut child = Command::new(prism_bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}}"
        )
        .unwrap();
        writeln!(stdin, "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{{\"name\":\"prism_health_check\"}}}}").unwrap();
    }

    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("prism_antivirus_scan"));
    assert!(stdout.contains("prism_storage_scan"));
    assert!(stdout.contains("prism_recommend"));
    assert!(stdout.contains("prism_root_causes"));
    assert!(stdout.contains("prism_architecture"));
    assert!(stdout.contains("prism_score_explain"));
    assert!(stdout.contains("healthy"));
}

#[test]
fn mcp_stdio_validates_all_17_tools_and_parse_errors() {
    let mut child = Command::new(prism_bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":\"init-1\",\"method\":\"initialize\"}}"
        )
        .unwrap();
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}}"
        )
        .unwrap();
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}}"
        )
        .unwrap();
        writeln!(stdin, "{{\"jsonrpc\":\"2.0\",\"id\":\"rc-1\",\"method\":\"tools/call\",\"params\":{{\"name\":\"prism_root_causes\",\"arguments\":{{\"path\":\".\"}}}}}}").unwrap();
        writeln!(stdin, "{{invalid json").unwrap();
    }

    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let expected = [
        "prism_scan",
        "prism_entropy",
        "prism_graph",
        "prism_sca",
        "prism_logs",
        "prism_db",
        "prism_antivirus_scan",
        "prism_c_audit",
        "prism_policy_check",
        "prism_obfuscation_scan",
        "prism_storage_scan",
        "prism_recommend",
        "prism_root_causes",
        "prism_architecture",
        "prism_score_explain",
        "prism_health_check",
        "prism_system",
        "prism_list_analyzers",
        "prism_self_audit",
        "prism_status",
    ];
    for t in expected {
        assert!(stdout.contains(t), "missing MCP tool: {}", t);
    }
    assert!(stdout.contains("\"id\":\"init-1\""));
    assert!(stdout.contains("\"id\":\"rc-1\""));
    assert!(stdout.contains("-32700"));
}

#[test]
fn suite_all_outputs_grouped_json_and_detects_expired_dates() {
    let dir = temp_dir("suite");
    fs::write(dir.join("cert.toml"), "cert_expires = \"2023-01-15\"\n").unwrap();
    let out = Command::new(prism_bin())
        .args(["suite", "all", dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"vulns\""));
    assert!(stdout.contains("\"flaws\""));
    assert!(stdout.contains("\"malware\""));
    assert!(stdout.contains("\"cache\""));
    assert!(stdout.contains("\"expired_dates\":1"));
    let _ = fs::remove_dir_all(&dir);
}
