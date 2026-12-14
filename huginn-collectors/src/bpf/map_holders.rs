//! Processes holding the maps of BPF programs (source group C: per-process
//! fd tables).
//!
//! A program's maps are its configuration and its state: an allowlist, the
//! pids it watches, a switch that turns it off. Whoever holds a map fd can
//! rewrite them, and so change what the program does without detaching
//! it. Every `anon_inode:bpf-map` fd in `/proc/*/fd` is a holder; each
//! program in the IDR lists the maps it uses. Each holder of one of a
//! program's maps is an observation of that program, under
//! `map_holder_pid`, not `pid`: holding a map doesn't own the program.
//! Attribution compares the holders with the program's owner.

use std::collections::HashMap;
use std::fs;

use huginn_core::{CollectError, Collector, HookClass, KernelRef, Observed, SourceGroup};
use serde_json::json;

use super::sys;

pub struct ProcBpfMapHolders;

/// (pid, fd) of every process fd on each map id
fn map_holders() -> HashMap<u32, Vec<(u32, u32)>> {
    let mut out: HashMap<u32, Vec<(u32, u32)>> = HashMap::new();
    for entry in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if !fs::read_link(fd.path()).is_ok_and(|t| t.as_os_str() == "anon_inode:bpf-map") {
                continue;
            }
            let Some(n) = fd.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
                continue;
            };
            let Ok(text) = fs::read_to_string(entry.path().join("fdinfo").join(n.to_string()))
            else {
                continue;
            };
            if let Some(id) = map_id(&text) {
                out.entry(id).or_default().push((pid, n));
            }
        }
    }
    out
}

fn map_id(fdinfo: &str) -> Option<u32> {
    fdinfo
        .lines()
        .find_map(|l| l.strip_prefix("map_id:"))
        .and_then(|v| v.trim().parse().ok())
}

impl Collector for ProcBpfMapHolders {
    fn name(&self) -> &'static str {
        "proc_bpf_map_holders"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::C
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        let holders = map_holders();
        if holders.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let mut id = 0;
        loop {
            id = match sys::prog_next_id(id) {
                Ok(next) => next,
                Err(libc::ENOENT) => break,
                Err(libc::EPERM) | Err(libc::EACCES) => {
                    return Err(CollectError::Skipped(
                        "proc_bpf_map_holders: EPERM (need CAP_BPF or CAP_SYS_ADMIN)".into(),
                    ));
                }
                Err(e) => {
                    return Err(CollectError::Skipped(format!(
                        "proc_bpf_map_holders: PROG_GET_NEXT_ID errno {e}"
                    )));
                }
            };
            let Ok(fd) = sys::prog_fd_by_id(id) else { continue };
            let (Ok(brief), Ok(maps)) = (sys::prog_brief(&fd), sys::prog_map_ids(&fd)) else {
                continue;
            };
            out.extend(observations(&brief, &maps, &holders));
        }
        Ok(out)
    }
}

fn observations(
    prog: &sys::ProgBrief,
    maps: &[u32],
    holders: &HashMap<u32, Vec<(u32, u32)>>,
) -> Vec<Observed> {
    maps.iter()
        .flat_map(|m| holders.get(m).into_iter().flatten().map(move |h| (*m, *h)))
        .map(|(map_id, (pid, fd))| Observed {
            class: HookClass::BpfProg,
            kernel_ref: KernelRef::BpfProgTag(prog.tag.clone()),
            attach_point: None,
            raw: json!({
                "prog_id":        prog.id,
                "map_id":         map_id,
                "map_holder_pid": pid,
                "fd":             fd,
            }),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_holder_of_each_map_is_an_observation() {
        let prog = sys::ProgBrief { prog_type: 1, id: 31, tag: "aa".into(), name: "x".into() };
        let holders = HashMap::from([(5, vec![(100, 7), (200, 3)]), (6, vec![(100, 8)])]);
        let obs = observations(&prog, &[5, 9], &holders);
        assert_eq!(obs.len(), 2);
        assert_eq!(obs[0].raw["map_holder_pid"], 100);
        assert_eq!(obs[1].raw["map_holder_pid"], 200);
        assert!(obs[0].raw.get("pid").is_none(), "a map holder doesn't own the program");
        assert_eq!(map_id("map_type:\t2\nkey_size:\t4\nmap_id:\t12\n"), Some(12));
    }

    #[test]
    fn collects_or_skips() {
        match ProcBpfMapHolders.collect() {
            Ok(_) | Err(CollectError::Skipped(_)) => {}
            Err(e) => panic!("{e:?}"),
        }
    }
}
