use std::process::Command;

fn huginn() -> Command {
    Command::new(env!("CARGO_BIN_EXE_huginn"))
}

fn running_as_root() -> bool {
    huginn_core::host::effective_uid().unwrap() == 0
}

// ── scan ──────────────────────────────────────────────────────────────────────

#[test]
fn scan_refuses_without_root() {
    if running_as_root() {
        return;
    }
    let out = huginn().args(["scan", "--json"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty(), "no partial report on stdout");
    assert!(String::from_utf8_lossy(&out.stderr).contains("needs root"));
}

/// M0 exit criterion. Runs only as root: `sudo -E cargo test -p huginn-cli`.
#[test]
fn scan_json_as_root_is_valid_report() {
    if !running_as_root() {
        eprintln!("skipping: needs root");
        return;
    }
    let out = huginn().args(["scan", "--json"]).output().unwrap();
    assert!(out.status.success());
    let report: huginn_core::Report = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report.schema_version, huginn_core::SCHEMA_VERSION);
}

#[test]
fn scan_sarif_as_root_is_valid_sarif() {
    if !running_as_root() {
        eprintln!("skipping: needs root");
        return;
    }
    let out = huginn().args(["scan", "--sarif"]).output().unwrap();
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["version"], "2.1.0");
    assert!(v["runs"][0]["results"].is_array());
}

// ── diff ──────────────────────────────────────────────────────────────────────

#[test]
fn diff_two_identical_files_is_clean() {
    let report = minimal_report_json();
    let f = write_tmp("baseline.json", report);
    let out = huginn()
        .args([
            "diff",
            f.path().to_str().unwrap(),
            f.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "exit non-zero: {:?}", out.status);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("clean"));
}

#[test]
fn diff_two_different_files_exits_1() {
    let baseline = minimal_report_json();
    let current = r#"{"schema_version":1,"huginn_version":"0.0.1","scanned_at":0,"host":{},"hooks":[],"skipped":[]}"#;
    let f1 = write_tmp("diff_baseline.json", baseline);
    let f2 = write_tmp("diff_current.json", current);
    let out = huginn()
        .args([
            "diff",
            f1.path().to_str().unwrap(),
            f2.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected exit 1 (differences found)"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains('-'), "expected removed hook marker");
}

#[test]
fn diff_json_output_is_parseable() {
    let report = minimal_report_json();
    let f = write_tmp("diff_json.json", report);
    let out = huginn()
        .args([
            "diff",
            "--json",
            f.path().to_str().unwrap(),
            f.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v["new_hooks"].is_array());
    assert!(v["removed_hooks"].is_array());
    assert!(v["changed"].is_array());
}

#[test]
fn diff_missing_baseline_exits_2_not_1() {
    let out = huginn()
        .args([
            "diff",
            "/nonexistent/baseline.json",
            "/nonexistent/current.json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "1 would read as 'differences found'"
    );
}

// ── explain ───────────────────────────────────────────────────────────────────

#[test]
fn explain_known_id_prints_detail() {
    let f = write_tmp("explain_report.json", minimal_report_json());
    let out = huginn()
        .args(["explain", "h0", f.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("h0"));
    assert!(stdout.contains("BpfProg"));
}

#[test]
fn explain_unknown_id_errors() {
    let f = write_tmp("explain_missing.json", minimal_report_json());
    let out = huginn()
        .args(["explain", "h999", f.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("h999"));
}

#[test]
fn explain_reads_stdin() {
    use std::io::Write;
    let report = minimal_report_json();
    let mut child = huginn()
        .args(["explain", "h0"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(report.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// ── helpers ───────────────────────────────────────────────────────────────────

fn minimal_report_json() -> &'static str {
    r#"{
  "schema_version": 1,
  "huginn_version": "0.0.1",
  "scanned_at": 0,
  "host": {},
  "hooks": [{
    "id": "h0",
    "class": "bpf_prog",
    "kernel_ref": {"kind": "bpf_prog_tag", "value": "deadbeef00112233"},
    "observations": [],
    "props": {},
    "verdict": "unexplained",
    "flags": []
  }],
  "skipped": []
}"#
}

fn write_tmp(name: &str, content: &str) -> tempfile::NamedTempFile {
    use std::io::Write;
    let mut f = tempfile::Builder::new()
        .prefix(name)
        .suffix(".json")
        .tempfile()
        .unwrap();
    f.write_all(content.as_bytes()).unwrap();
    f
}
