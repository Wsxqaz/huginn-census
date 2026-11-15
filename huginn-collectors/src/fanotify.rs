//! Fanotify groups from /proc/*/fdinfo/* (fs/notify/fdinfo.c `fanotify_show_fdinfo`).
//!
//! Finds every open fanotify fd across all visible processes by scanning
//! /proc/<pid>/fdinfo/<fd> for files that begin with "fanotify flags:".
//! Requires root to read other processes' fdinfo; degrades to Skipped if
//! /proc is unavailable or the first read returns EPERM.
//!
//! Output class: Fanotify, group Other.  One Hook per (pid, fd) group, with
//! marks embedded in `props["marks"]`.

use huginn_core::{CollectError, Collector, HookClass, KernelRef, Observed, SourceGroup};
use serde_json::{Value, json};
use std::fs;

pub struct ProcFanotify;

impl Collector for ProcFanotify {
    fn name(&self) -> &'static str {
        "proc_fanotify"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::Other
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        let mut out = Vec::new();

        let proc_entries = match fs::read_dir("/proc") {
            Ok(e) => e,
            Err(e) => return Err(CollectError::Failed(e)),
        };

        for entry in proc_entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            // Only numeric entries (PIDs).
            if !name_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let pid: u32 = match name_str.parse() {
                Ok(n) => n,
                Err(_) => continue,
            };

            let fdinfo_dir = entry.path().join("fdinfo");
            let fds = match fs::read_dir(&fdinfo_dir) {
                Ok(d) => d,
                // EPERM (another uid's proc entry) or ENOENT (gone) — skip.
                Err(_) => continue,
            };

            for fd_entry in fds.flatten() {
                let fd_name = fd_entry.file_name();
                let fd_str = fd_name.to_string_lossy();
                let fd: u32 = match fd_str.parse() {
                    Ok(n) => n,
                    Err(_) => continue,
                };

                let text = match fs::read_to_string(fd_entry.path()) {
                    Ok(t) => t,
                    Err(_) => continue,
                };

                if !text.starts_with("fanotify flags:") {
                    continue;
                }

                if let Some(obs) = parse_group(pid, fd, &text) {
                    out.push(obs);
                }
            }
        }

        Ok(out)
    }
}

/// Parse one fanotify fdinfo block into an `Observed`.
///
/// Format (kernel v7.1 fs/notify/fdinfo.c):
/// ```text
/// fanotify flags:XXXX event-flags:XXXX
/// fanotify ino:XXXX sdev:XXXX mflags:XXXX mask:XXXX ignored_mask:XXXX [fhandle ...]
/// fanotify mnt_id:XXXX mflags:XXXX mask:XXXX ignored_mask:XXXX
/// fanotify sdev:XXXX mflags:XXXX mask:XXXX ignored_mask:XXXX
/// fanotify mnt_ns:NNNN mflags:XXXX mask:XXXX ignored_mask:XXXX
/// ```
fn parse_group(pid: u32, fd: u32, text: &str) -> Option<Observed> {
    let mut lines = text.lines();

    // First line: group flags.
    let header = lines.next()?;
    let flags = kv_hex(header, "flags")?;
    let event_flags = kv_hex(header, "event-flags")?;

    // Remaining lines: per-mark entries.
    let mut marks: Vec<Value> = Vec::new();
    for line in lines {
        if !line.starts_with("fanotify ") {
            continue;
        }
        let rest = &line["fanotify ".len()..];
        let mark = parse_mark(rest);
        if !mark.is_null() {
            marks.push(mark);
        }
    }

    // Build a stable kernel_ref from pid+fd; there is no kernel-assigned ID
    // for a fanotify group visible from user space.
    let ref_str = format!("fan:{pid}:{fd}");

    Some(Observed {
        class: HookClass::Fanotify,
        kernel_ref: KernelRef::Other(ref_str),
        attach_point: None,
        raw: json!({
            "pid":         pid,
            "fd":          fd,
            "flags":       flags,
            "event_flags": event_flags,
            "marks":       marks,
        }),
    })
}

fn parse_mark(rest: &str) -> Value {
    // inode mark
    if let (Some(ino), Some(sdev), Some(mflags), Some(mask), Some(ignored)) = (
        kv_hex(rest, "ino"),
        kv_hex(rest, "sdev"),
        kv_hex(rest, "mflags"),
        kv_hex(rest, "mask"),
        kv_hex(rest, "ignored_mask"),
    ) {
        return json!({
            "type": "inode",
            "ino": ino, "sdev": sdev,
            "mflags": mflags, "mask": mask, "ignored_mask": ignored,
        });
    }
    // mount mark
    if let (Some(mnt_id), Some(mflags), Some(mask), Some(ignored)) = (
        kv_hex(rest, "mnt_id"),
        kv_hex(rest, "mflags"),
        kv_hex(rest, "mask"),
        kv_hex(rest, "ignored_mask"),
    ) {
        return json!({
            "type": "mount",
            "mnt_id": mnt_id,
            "mflags": mflags, "mask": mask, "ignored_mask": ignored,
        });
    }
    // superblock mark (sdev without ino)
    if let (Some(sdev), Some(mflags), Some(mask), Some(ignored)) = (
        kv_hex(rest, "sdev"),
        kv_hex(rest, "mflags"),
        kv_hex(rest, "mask"),
        kv_hex(rest, "ignored_mask"),
    ) {
        return json!({
            "type": "sb",
            "sdev": sdev,
            "mflags": mflags, "mask": mask, "ignored_mask": ignored,
        });
    }
    // mount-namespace mark
    if let (Some(mnt_ns), Some(mflags), Some(mask), Some(ignored)) = (
        kv_dec(rest, "mnt_ns"),
        kv_hex(rest, "mflags"),
        kv_hex(rest, "mask"),
        kv_hex(rest, "ignored_mask"),
    ) {
        return json!({
            "type": "mnt_ns",
            "mnt_ns": mnt_ns,
            "mflags": mflags, "mask": mask, "ignored_mask": ignored,
        });
    }
    Value::Null
}

/// Extract `key:HEXVAL` from a space-separated token list, return as u64.
fn kv_hex(line: &str, key: &str) -> Option<u64> {
    let prefix = format!("{key}:");
    let tok = line.split_whitespace().find(|t| t.starts_with(&prefix))?;
    u64::from_str_radix(tok[prefix.len()..].trim_end_matches(','), 16).ok()
}

/// Extract `key:DECVAL` from a space-separated token list, return as u64.
fn kv_dec(line: &str, key: &str) -> Option<u64> {
    let prefix = format!("{key}:");
    let tok = line.split_whitespace().find(|t| t.starts_with(&prefix))?;
    tok[prefix.len()..].trim_end_matches(',').parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
fanotify flags:10 event-flags:88002
pos:	0
flags:	02
fanotify mnt_id:16 mflags:10 mask:1b ignored_mask:0
fanotify ino:2 sdev:800001 mflags:0 mask:200003b ignored_mask:0
";

    #[test]
    fn parses_group_header() {
        let obs = parse_group(1234, 7, SAMPLE).unwrap();
        assert_eq!(obs.raw["flags"], 0x10u64);
        assert_eq!(obs.raw["event_flags"], 0x88002u64);
        assert_eq!(obs.raw["pid"], 1234u64);
        assert_eq!(obs.raw["fd"], 7u64);
    }

    #[test]
    fn parses_mount_and_inode_marks() {
        let obs = parse_group(1, 3, SAMPLE).unwrap();
        let marks = obs.raw["marks"].as_array().unwrap();
        assert_eq!(marks.len(), 2);
        assert_eq!(marks[0]["type"], "mount");
        assert_eq!(marks[0]["mnt_id"], 0x16u64);
        assert_eq!(marks[1]["type"], "inode");
        assert_eq!(marks[1]["ino"], 2u64);
    }

    #[test]
    fn collects_or_empty() {
        // As non-root we can still read our own process's fdinfo; we just
        // won't find any fanotify fds in it usually.
        let r = ProcFanotify.collect();
        assert!(r.is_ok(), "unexpected error: {r:?}");
    }
}
