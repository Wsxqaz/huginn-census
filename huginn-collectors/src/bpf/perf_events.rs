//! BPF programs attached through perf events, by the process holding each
//! event (source group C: per-process fd tables).
//!
//! bpftrace, libbpf's `attach_kprobe` and `attach_uprobe`, and Aya attach a
//! program to a kprobe, uprobe or tracepoint by opening a perf event and
//! attaching the program to it. On kernels before 5.15, and whenever the
//! loader doesn't ask for a link, nothing else records which process that
//! is: `kprobes/list` lists the probe with no owner, and the program's own
//! fd may be closed. `BPF_TASK_FD_QUERY` on each `anon_inode:[perf_event]`
//! fd answers it, as `bpftool perf` does.
//!
//! Each such fd gives two observations:
//! - the program (keyed by tag), held by the process, so it is attributed
//!   even when the process closed the program's own fd;
//! - the probe: a kprobe keyed like `kprobes/list` (`sym` or
//!   `sym [module]`), so it merges with that sighting and gets an owner; a
//!   uprobe keyed by the file's inode and the offset, like the kernel's own
//!   table of uprobes (`kmem_uprobes`).
//!   Tracepoints and raw tracepoints get the program observation only.

use std::fs;

use huginn_core::{CollectError, Collector, HookClass, KernelRef, Observed, SourceGroup};
use serde_json::json;

use super::sys::{self, PerfProbe, FD_TYPE_NAMES};
use crate::uprobe::Symbolizer;

pub struct ProcPerfEvents;

impl Collector for ProcPerfEvents {
    fn name(&self) -> &'static str {
        "proc_perf_events"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::C
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        let mut out = Vec::new();
        let mut syms = Symbolizer::default();
        for entry in fs::read_dir("/proc").map_err(CollectError::Failed)?.flatten() {
            let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
                continue;
            };
            let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                if !fs::read_link(fd.path()).is_ok_and(|t| t.as_os_str() == "anon_inode:[perf_event]") {
                    continue;
                }
                let Some(fd) = fd.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
                    continue;
                };
                let Some(probe) = sys::task_fd_query(pid, fd) else {
                    continue;
                };
                let prog = sys::prog_fd_by_id(probe.prog_id)
                    .and_then(|f| sys::prog_brief(&f))
                    .ok();
                out.extend(observations(
                    pid,
                    fd,
                    &probe,
                    prog.as_ref().map(|p| p.tag.as_str()),
                    &mut syms,
                ));
            }
        }
        Ok(out)
    }
}

/// The probe's key, as the other views of it name it. A uprobe's path is
/// the one it was made with, as the process holding it sees it, so it is
/// looked up under that process's root.
fn probe_ref(pid: u32, probe: &PerfProbe) -> Option<(HookClass, KernelRef)> {
    match probe.fd_type {
        // kprobe, kretprobe
        2 | 3 => {
            let key = match probe.name.split_once(':') {
                _ if probe.name.is_empty() => format!("{:#018x}", probe.addr),
                Some((module, sym)) => format!("{sym} [{module}]"),
                None => probe.name.clone(),
            };
            let r = if probe.name.is_empty() {
                KernelRef::Other(key)
            } else {
                KernelRef::Function(key)
            };
            Some((HookClass::Kprobe, r))
        }
        // uprobe, uretprobe: keyed like the kernel's table, by inode
        4 | 5 => Some((
            HookClass::Uprobe,
            crate::uprobe::key_for_path_in(&proc_root(pid), &probe.name, probe.offset).0,
        )),
        _ => None,
    }
}

fn proc_root(pid: u32) -> String {
    format!("/proc/{pid}/root")
}

fn observations(
    pid: u32,
    fd: u32,
    probe: &PerfProbe,
    tag: Option<&str>,
    syms: &mut Symbolizer,
) -> Vec<Observed> {
    let fd_type = FD_TYPE_NAMES
        .get(probe.fd_type as usize)
        .copied()
        .unwrap_or("unknown");
    let raw = json!({
        "pid":      pid,
        "fd":       fd,
        "prog_id":  probe.prog_id,
        "prog_tag": tag,
        "fd_type":  fd_type,
        "name":     probe.name,
        "offset":   probe.offset,
        "addr":     (probe.addr != 0).then(|| format!("{:#x}", probe.addr)),
    });
    let mut out = Vec::new();
    if let Some(tag) = tag {
        out.push(Observed {
            class: HookClass::BpfProg,
            kernel_ref: KernelRef::BpfProgTag(tag.to_string()),
            attach_point: Some(format!("{fd_type} {}", probe.name)),
            raw: raw.clone(),
        });
    }
    if let Some((class, kernel_ref)) = probe_ref(pid, probe) {
        let mut raw = raw;
        if class == HookClass::Uprobe {
            let about = syms.describe_in(&proc_root(pid), &probe.name, probe.offset);
            crate::uprobe::merge(&mut raw, about);
        }
        out.push(Observed {
            class,
            kernel_ref,
            attach_point: Some(probe.name.clone()),
            raw,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(fd_type: u32, name: &str) -> PerfProbe {
        PerfProbe { prog_id: 44, fd_type, name: name.into(), offset: 0x3e2a0, addr: 0 }
    }

    #[test]
    fn kprobes_are_keyed_like_kprobes_list() {
        let obs = observations(100, 9, &probe(2, "do_unlinkat"), Some("aabbccddeeff0011"), &mut Symbolizer::default());
        assert_eq!(obs.len(), 2);
        assert_eq!(obs[0].kernel_ref, KernelRef::BpfProgTag("aabbccddeeff0011".into()));
        assert_eq!(obs[0].raw["pid"], 100);
        assert_eq!(obs[1].class, HookClass::Kprobe);
        assert_eq!(obs[1].kernel_ref, KernelRef::Function("do_unlinkat".into()));
        let obs = observations(100, 9, &probe(3, "nf_tables:nft_do_chain"), None, &mut Symbolizer::default());
        assert_eq!(obs.len(), 1, "no program observation without its tag");
        assert_eq!(obs[0].kernel_ref, KernelRef::Function("nft_do_chain [nf_tables]".into()));
        assert_eq!(obs[0].raw["fd_type"], "kretprobe");
    }

    #[test]
    fn uprobes_are_keyed_by_file_and_offset() {
        let obs = observations(7, 3, &probe(4, "/nonexistent/libssl.so.3"), Some("00"), &mut Symbolizer::default());
        assert_eq!(obs[1].class, HookClass::Uprobe);
        assert_eq!(obs[1].kernel_ref, KernelRef::Other("uprobe:/nonexistent/libssl.so.3+0x3e2a0".into()));
    }

    #[test]
    fn tracepoints_give_the_program_only() {
        let obs = observations(7, 3, &probe(1, "sched_switch"), Some("00"), &mut Symbolizer::default());
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].class, HookClass::BpfProg);
        assert_eq!(obs[0].attach_point.as_deref(), Some("tracepoint sched_switch"));
    }

    #[test]
    fn collects_or_empty() {
        assert!(ProcPerfEvents.collect().is_ok());
    }
}
