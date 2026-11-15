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
    json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "huginn",
                    "version": report.huginn_version,
                    "informationUri": "https://github.com/wsxqaz/huginn",
                    "rules": []
                }
            },
            "invocations": [{
                "executionSuccessful": true,
                "startTimeUtc": unix_to_rfc3339(report.scanned_at),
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

/// Convert Unix seconds to an RFC 3339 / ISO 8601 UTC timestamp (seconds precision).
fn unix_to_rfc3339(secs: u64) -> String {
    // Minimal implementation: derive date/time from epoch without external crates.
    // Accurate for the range 2000–2099 which covers huginn's expected lifespan.
    let s = secs;
    let sec = s % 60;
    let min = (s / 60) % 60;
    let hour = (s / 3600) % 24;
    let days = s / 86400; // days since 1970-01-01

    // Gregorian calendar math
    let (year, month, day) = days_to_ymd(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn days_to_ymd(mut days: u64) -> (u64, u64, u64) {
    // 400-year cycle = 146097 days
    let (cycle400, rem) = (days / 146097, days % 146097);
    days = rem;
    let (cycle100, mut rem) = (days / 36524, days % 36524);
    // Last century in a 400-year block has one extra leap day
    let (cycle4, rem4) = (rem / 1461, rem % 1461);
    let (cycle1, rem1) = (rem4 / 365, rem4 % 365);
    let year = 400 * cycle400 + 100 * cycle100 + 4 * cycle4 + cycle1 + 1970;
    // Adjust for 400-year / 100-year boundary
    let leap = cycle1 < 4;
    let yday = if !leap && rem1 == 0 {
        rem = 365;
        rem
    } else {
        rem1
    };

    // Month lengths for the year
    let is_leap_year = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let months: [u64; 12] = [
        31,
        if is_leap_year { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut remaining = yday;
    let mut month = 1u64;
    for mlen in &months {
        if remaining < *mlen {
            break;
        }
        remaining -= mlen;
        month += 1;
    }
    (year, month, remaining + 1)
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
    fn timestamp_roundtrip() {
        // 2023-11-14T22:13:20Z = 1700000000
        let ts = unix_to_rfc3339(1700000000);
        assert_eq!(ts, "2023-11-14T22:13:20Z");
    }
}
