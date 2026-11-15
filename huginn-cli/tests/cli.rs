use std::process::Command;

fn huginn() -> Command {
    Command::new(env!("CARGO_BIN_EXE_huginn"))
}

fn running_as_root() -> bool {
    huginn_core::host::effective_uid().unwrap() == 0
}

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
