//! SARIF 2.1.0 output for huginn reports.
//!
//! Each hook becomes one SARIF result.  Verdict maps to SARIF level:
//!   Inconsistent → error   (needs immediate investigation)
//!   Unexplained  → warning (no package owner found)
//!   Explained    → note    (package-owned, no catalog entry)
//!   Known        → none    (expected; suppressed by default in tools)
//!
//! Rule IDs follow the pattern `HUGINN-{CLASS}` (e.g. `HUGINN-BpfProg`).
//! Consumers can suppress individual rule IDs to whitelist expected hooks.
//!
//! Reference: <https://docs.oasis-open.org/sarif/sarif/v2.1.0/>

use serde_json::{Value, json};

use crate::model::{Flag, Hook, Verdict};
use crate::report::Report;

const SARIF_SCHEMA: &str =
    "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.6.json";

/// Render a `Report` as a SARIF 2.1.0 JSON object.
pub fn report_to_sarif(report: &Report) -> Value {
    let results: Vec<Value> = report.hooks.iter().map(hook_to_result).collect();
    let notifications: Vec<Value> = report
        .host_warnings()
        .into_iter()
        .map(|text| {
            json!({
                "level": "warning",
                "message": { "text": text },
            })
        })
        .collect();
    json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "huginn",
                    "version": report.huginn_version,
                    "informationUri": "https://github.com/Wsxqaz/huginn-census",
                    "rules": []
                }
            },
            "invocations": [{
                "executionSuccessful": true,
                "startTimeUtc": unix_to_rfc3339(report.scanned_at),
                "toolExecutionNotifications": notifications,
            }],
            "results": results
        }]
    })
}

fn hook_to_result(hook: &Hook) -> Value {
    let level = verdict_level(hook.verdict);
    let rule_id = format!("HUGINN-{:?}", hook.class);
    let message_text = build_message(hook);
    let flags: Vec<String> = hook.flags.iter().map(flag_name).collect();

    let mut props = json!({
        "huginnId": hook.id,
        "class": format!("{:?}", hook.class),
        "verdict": format!("{:?}", hook.verdict),
    });
    if !flags.is_empty() {
        props["flags"] = json!(flags);
    }
    if let Some(owner) = &hook.owner {
        if let Some(exe) = &owner.exe {
            props["exe"] = json!(exe);
        }
        if let Some(pkg) = &owner.package {
            props["package"] = json!(pkg);
        }
        if let Some(vendor) = &owner.vendor {
            props["vendor"] = json!(vendor);
        }
    }
    if let Some(ap) = &hook.attach_point {
        props["attachPoint"] = json!(ap);
    }

    json!({
        "ruleId": rule_id,
        "level": level,
        "message": { "text": message_text },
        "properties": props,
    })
}

fn verdict_level(v: Verdict) -> &'static str {
    match v {
        Verdict::Inconsistent => "error",
        Verdict::Unexplained => "warning",
        Verdict::Explained => "note",
        Verdict::Known => "none",
    }
}

fn flag_name(f: &Flag) -> String {
    match f {
        Flag::Orphan => "Orphan".into(),
        Flag::DeletedExe => "DeletedExe".into(),
        Flag::MemfdExe => "MemfdExe".into(),
        Flag::NotFiring => "NotFiring".into(),
        Flag::OutOfTree => "OutOfTree".into(),
        Flag::UnsignedModule => "UnsignedModule".into(),
        Flag::RiskyHelper(s) => format!("RiskyHelper({s})"),
        Flag::HidingTarget(s) => format!("HidingTarget({s})"),
        Flag::UnbackedCode(s) => format!("UnbackedCode({s})"),
        Flag::Unpatched(s) => format!("Unpatched({s})"),
        Flag::Unreachable(s) => format!("Unreachable({s})"),
        Flag::Shadowed(s) => format!("Shadowed({s})"),
        Flag::ForeignMapHolder(s) => format!("ForeignMapHolder({s})"),
    }
}

fn build_message(hook: &Hook) -> String {
    let ref_str = format!("{:?}", hook.kernel_ref);
    let owner_str = hook
        .owner
        .as_ref()
        .and_then(|o| o.exe.as_deref().or(o.package.as_deref()))
        .unwrap_or("unknown owner");
    format!(
        "{:?} {} verdict={:?} owner={}",
        hook.class, ref_str, hook.verdict, owner_str
    )
}

/// Convert Unix seconds to an RFC 3339 UTC timestamp (seconds precision).
fn unix_to_rfc3339(secs: u64) -> String {
    let (sec, min, hour) = (secs % 60, (secs / 60) % 60, (secs / 3600) % 24);
    let (year, month, day) = civil_from_days((secs / 86400) as i64);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Days since 1970-01-01 to (year, month, day); Howard Hinnant's `civil_from_days`.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HookClass, KernelRef, Verdict};
    use crate::report::Report;
    use std::collections::BTreeMap;

    fn minimal_report() -> Report {
        Report {
            schema_version: 1,
            huginn_version: "0.0.1".into(),
            scanned_at: 1700000000,
            host: Default::default(),
            hooks: vec![Hook {
                id: "h0".into(),
                class: HookClass::BpfProg,
                kernel_ref: KernelRef::BpfProgTag("deadbeef00112233".into()),
                attach_point: None,
                observations: vec![],
                owner: None,
                props: BTreeMap::new(),
                verdict: Verdict::Unexplained,
                flags: vec![],
            }],
            skipped: vec![],
        }
    }

    #[test]
    fn sarif_has_required_fields() {
        let sarif = report_to_sarif(&minimal_report());
        assert_eq!(sarif["version"], "2.1.0");
        assert!(sarif["$schema"].as_str().unwrap().contains("sarif"));
        let results = &sarif["runs"][0]["results"];
        assert_eq!(results.as_array().unwrap().len(), 1);
        assert_eq!(results[0]["level"], "warning"); // Unexplained
        assert_eq!(results[0]["ruleId"], "HUGINN-BpfProg");
    }

    #[test]
    fn inconsistent_maps_to_error() {
        let mut r = minimal_report();
        r.hooks[0].verdict = Verdict::Inconsistent;
        let sarif = report_to_sarif(&r);
        assert_eq!(sarif["runs"][0]["results"][0]["level"], "error");
    }

    #[test]
    fn known_maps_to_none() {
        let mut r = minimal_report();
        r.hooks[0].verdict = Verdict::Known;
        let sarif = report_to_sarif(&r);
        assert_eq!(sarif["runs"][0]["results"][0]["level"], "none");
    }

    #[test]
    fn switched_off_hooks_are_a_warning() {
        let mut r = minimal_report();
        assert_eq!(
            report_to_sarif(&r)["runs"][0]["invocations"][0]["toolExecutionNotifications"],
            json!([])
        );
        r.host.kprobes_enabled = Some(false);
        let notes = &report_to_sarif(&r)["runs"][0]["invocations"][0]["toolExecutionNotifications"];
        assert_eq!(notes[0]["level"], "warning");
        assert!(
            notes[0]["message"]["text"]
                .as_str()
                .unwrap()
                .starts_with("kprobes/enabled=0")
        );
    }

    #[test]
    fn timestamp_roundtrip() {
        // 2023-11-14T22:13:20Z = 1700000000
        let ts = unix_to_rfc3339(1700000000);
        assert_eq!(ts, "2023-11-14T22:13:20Z");
    }

    #[test]
    fn timestamp_edges() {
        assert_eq!(unix_to_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(unix_to_rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(unix_to_rfc3339(4_107_542_399), "2100-02-28T23:59:59Z");
        assert_eq!(unix_to_rfc3339(4_107_542_400), "2100-03-01T00:00:00Z");
        assert_eq!(unix_to_rfc3339(1_798_761_599), "2026-12-31T23:59:59Z");
    }
}
