//! BPF program fd scan via /proc/*/fd + /proc/*/fdinfo (source group C: per-process fd tables).
//!
//! Finds every open BPF program fd by checking symlinks in /proc/<pid>/fd/:
//! BPF prog fds resolve to `anon_inode:bpf-prog`.  For each one, reads
//! /proc/<pid>/fdinfo/<fd> to get prog_id, prog_tag, run statistics.
//!
//! The prog_tag is the same key used by BpfProgIdr (group A), so observations
//! from both groups merge into one Hook — the cross-source join happens automatically
//! in the scan engine.  Any tag visible here but absent from group A is a potential
//! hiding attempt (Inconsistent verdict, assigned in M3).
//!
//! Requires root to read other processes' fd directories.  Returns Ok([]) as
//! non-root (can read own fds but won't find any bpf-prog fds in tests).

use std::fs;

use huginn_core::{CollectError, Collector, HookClass, KernelRef, Observed, SourceGroup};
use serde_json::json;

pub struct ProcBpfFdinfo;

impl Collector for ProcBpfFdinfo {
    fn name(&self) -> &'static str {
        "proc_bpf_fdinfo"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::C
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        let mut out = Vec::new();

        for entry in fs::read_dir("/proc")
            .map_err(CollectError::Failed)?
            .flatten()
        {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if !name_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let pid: u32 = match name_str.parse() {
                Ok(n) => n,
                Err(_) => continue,
            };

            let fd_dir = entry.path().join("fd");
            let fdinfo_dir = entry.path().join("fdinfo");

            let fd_entries = match fs::read_dir(&fd_dir) {
                Ok(d) => d,
                Err(_) => continue, // gone or no permission
            };

            for fd_entry in fd_entries.flatten() {
                // Check if this fd is a BPF prog fd via its symlink target.
                let fd_path = fd_entry.path();
                let target = match fs::read_link(&fd_path) {
                    Ok(t) => t,
                    Err(_) => continue,
                };
                if target.to_str() != Some("anon_inode:bpf-prog") {
                    continue;
                }

                let fd_name = fd_entry.file_name();
                let fd_str = fd_name.to_string_lossy();
                let fd: u32 = match fd_str.parse() {
                    Ok(n) => n,
                    Err(_) => continue,
                };

                let fdinfo_path = fdinfo_dir.join(&*fd_str);
                let text = match fs::read_to_string(&fdinfo_path) {
                    Ok(t) => t,
                    Err(_) => continue,
                };

                if let Some(obs) = parse_bpf_fdinfo(pid, fd, &text) {
                    out.push(obs);
                }
            }
        }

        Ok(out)
    }
}

/// Parse one BPF prog fdinfo block.
///
/// Relevant fields (kernel/bpf/syscall.c `bpf_prog_show_fdinfo`):
/// ```text
/// prog_id:          42
/// prog_type:        29
/// prog_tag:         deadbeef00112233
/// run_cnt:          1234
/// run_time_ns:      56789012
/// recursion_misses: 0
/// verified_insns:   1024
/// ```
/// (Preceded by standard pos/flags/mnt_id lines from do_show_fdinfo.)
pub(crate) fn parse_bpf_fdinfo(pid: u32, fd: u32, text: &str) -> Option<Observed> {
    let prog_tag = kv_str(text, "prog_tag:")?;
    let prog_id: u32 = kv_str(text, "prog_id:")?.parse().ok()?;
    let prog_type: u32 = kv_str(text, "prog_type:")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let run_cnt: u64 = kv_str(text, "run_cnt:")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let run_time_ns: u64 = kv_str(text, "run_time_ns:")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let recursion_misses: u64 = kv_str(text, "recursion_misses:")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let verified_insns: u32 = kv_str(text, "verified_insns:")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    Some(Observed {
        class: HookClass::BpfProg,
        kernel_ref: KernelRef::BpfProgTag(prog_tag.to_string()),
        attach_point: None,
        raw: json!({
            "pid":              pid,
            "fd":               fd,
            "prog_id":          prog_id,
            "prog_tag":         prog_tag,
            "prog_type":        prog_type,
            "run_cnt":          run_cnt,
            "run_time_ns":      run_time_ns,
            "recursion_misses": recursion_misses,
            "verified_insns":   verified_insns,
        }),
    })
}

/// Extract the value of `key\t<value>` from an fdinfo block.
fn kv_str<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            return Some(rest.trim());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
pos:\t0
flags:\t02
mnt_id:\t22
prog_id:\t42
prog_type:\t29
prog_tag:\tdeadbeef00112233
run_cnt:\t1234
run_time_ns:\t56789012
recursion_misses:\t0
verified_insns:\t1024
";

    #[test]
    fn parses_fdinfo() {
        let obs = parse_bpf_fdinfo(1234, 7, SAMPLE).unwrap();
        assert_eq!(
            obs.kernel_ref,
            KernelRef::BpfProgTag("deadbeef00112233".into())
        );
        assert_eq!(obs.raw["pid"], 1234u64);
        assert_eq!(obs.raw["prog_id"], 42u64);
        assert_eq!(obs.raw["run_cnt"], 1234u64);
        assert_eq!(obs.raw["prog_type"], 29u64);
    }

    #[test]
    fn missing_prog_tag_returns_none() {
        let obs = parse_bpf_fdinfo(1, 1, "pos:\t0\nflags:\t02\n");
        assert!(obs.is_none());
    }

    #[test]
    fn collects_or_empty() {
        // As non-root: will iterate /proc but find no bpf-prog fds.
        let r = ProcBpfFdinfo.collect();
        assert!(r.is_ok(), "unexpected error: {r:?}");
    }
}
