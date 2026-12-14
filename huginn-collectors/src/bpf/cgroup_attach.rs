//! BPF programs attached to cgroups, from each cgroup of the v2 tree
//! (source group C: references that keep a program attached and alive
//! outside the program IDR).
//!
//! `BPF_PROG_QUERY` on a cgroup lists the programs attached to it for one
//! attach type, as `bpftool cgroup tree` does. That covers programs
//! attached the old way (`BPF_PROG_ATTACH`), which make no link and so
//! never appear in the link IDR: systemd's IP firewall and device filters,
//! runc's and crun's container device filters, and anyone else's.
//!
//! Each attachment is an observation of the program, keyed by tag, with the
//! cgroup's path, the attach type and the attach flags (`override`,
//! `multi`). A program a cgroup lists that the kernel can't open by its id
//! (`BPF_PROG_GET_FD_BY_ID` fails with ENOENT on a second query too) was
//! taken out of the program IDR while still attached: it is reported under
//! `bpf_prog_id:<id>` with `id_lookup` set, and found `Inconsistent`. One
//! detached between the two queries is left out.

use std::collections::HashMap;
use std::fs;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

use huginn_core::{CollectError, Collector, HookClass, KernelRef, Observed, SourceGroup};
use serde_json::json;

use super::names;
use super::sys;

pub struct BpfCgroupAttach;

/// The cgroup v2 tree. On hosts with only cgroup v1 or a hybrid tree, the
/// unified hierarchy (`unified`) is where cgroup BPF programs attach.
const ROOTS: &[&str] = &["/sys/fs/cgroup", "/sys/fs/cgroup/unified"];
/// Cgroups walked at most: a busy node has thousands.
const MAX_CGROUPS: usize = 100_000;

/// `enum bpf_attach_type` values that attach to a cgroup.
pub const CGROUP_ATTACH_TYPES: &[u32] = &[
    0, 1, 2, 3, 6, 8, 9, 10, 11, 12, 13, 14, 15, 18, 19, 20, 21, 22, 29, 30, 31, 32, 34,
];

/// `BPF_F_ALLOW_OVERRIDE`, `BPF_F_ALLOW_MULTI`
fn flag_name(flags: u32) -> &'static str {
    match flags {
        0 => "none",
        1 => "override",
        2 => "multi",
        _ => "other",
    }
}

impl Collector for BpfCgroupAttach {
    fn name(&self) -> &'static str {
        "bpf_cgroup_attach"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::C
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        let Some(root) = ROOTS.iter().map(Path::new).find(|r| is_cgroup2(r)) else {
            return Err(CollectError::Skipped(
                "bpf_cgroup_attach: no cgroup v2 hierarchy mounted".into(),
            ));
        };
        attachments_under(root)
    }
}

/// Every cgroup attachment in the cgroup v2 tree mounted at `root`, with
/// cgroup paths relative to it. A caller in a container that sees the
/// host's tree somewhere else (`/host/sys/fs/cgroup`) passes that.
pub fn attachments_under(root: &Path) -> Result<Vec<Observed>, CollectError> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    let mut walked = 0;
    let mut denied = false;
    // What runs for each cgroup that has processes, by attach type
    let mut effective: HashMap<(String, u32), Vec<u32>> = HashMap::new();
    let mut populated: Vec<String> = Vec::new();
    while let Some(dir) = stack.pop() {
        walked += 1;
        if walked > MAX_CGROUPS {
            break;
        }
        let path = cgroup_path(root, &dir);
        let has_procs = fs::read(dir.join("cgroup.procs")).is_ok_and(|p| !p.is_empty());
        if has_procs {
            populated.push(path.clone());
        }
        if let Ok(f) = fs::File::open(&dir) {
            for &t in CGROUP_ATTACH_TYPES {
                match sys::prog_query(f.as_raw_fd(), t, 0) {
                    Ok((flags, ids)) => {
                        for id in ids {
                            out.extend(attachment(f.as_raw_fd(), &path, t, flags, id));
                        }
                    }
                    Err(libc::EPERM) | Err(libc::EACCES) => denied = true,
                    // EINVAL: an attach type this kernel doesn't know
                    Err(_) => {}
                }
                if has_procs {
                    if let Ok((_, ids)) = sys::prog_query(f.as_raw_fd(), t, sys::BPF_F_QUERY_EFFECTIVE) {
                        effective.insert((path.clone(), t), ids);
                    }
                }
            }
        }
        for e in fs::read_dir(&dir).into_iter().flatten().flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                stack.push(e.path());
            }
        }
    }
    if denied && out.is_empty() {
        return Err(CollectError::Skipped(
            "bpf_cgroup_attach: BPF_PROG_QUERY EPERM (need CAP_NET_ADMIN)".into(),
        ));
    }
    for o in &mut out {
        reach(&mut o.raw, &populated, &effective);
    }
    Ok(out)
}

/// Whether an attachment runs for the processes it covers: those in its
/// cgroup and every cgroup below. A program attached with
/// `BPF_F_ALLOW_OVERRIDE` is replaced, for a cgroup below, by whatever
/// that cgroup attaches itself. Adds `processes_below` (cgroups with
/// processes it covers), `runs_for` (how many of them run it),
/// `shadowed_in` (some that don't) and `replaced_by` (what runs there
/// instead).
fn reach(
    raw: &mut serde_json::Value,
    populated: &[String],
    effective: &HashMap<(String, u32), Vec<u32>>,
) {
    let (Some(cgroup), Some(t), Some(id)) = (
        raw["cgroup"].as_str().map(str::to_string),
        raw["attach_type"].as_u64().map(|t| t as u32),
        raw["prog_id"].as_u64().map(|i| i as u32),
    ) else {
        return;
    };
    let below = |p: &str| {
        cgroup == "/" || p == cgroup || p.strip_prefix(cgroup.as_str()).is_some_and(|r| r.starts_with('/'))
    };
    let covered: Vec<&String> = populated.iter().filter(|p| below(p)).collect();
    let mut runs = 0;
    let mut shadowed = Vec::new();
    let mut replaced_by: Vec<u32> = Vec::new();
    for p in &covered {
        // Not asked: can't tell, so count it as running
        let Some(ids) = effective.get(&((*p).clone(), t)) else {
            runs += 1;
            continue;
        };
        if ids.contains(&id) {
            runs += 1;
        } else {
            if shadowed.is_empty() {
                replaced_by = ids.clone();
            }
            shadowed.push((*p).clone());
        }
    }
    shadowed.sort();
    shadowed.truncate(3);
    raw["processes_below"] = json!(covered.len());
    raw["runs_for"] = json!(runs);
    raw["shadowed_in"] = json!(shadowed);
    raw["replaced_by"] = json!(replaced_by);
}

fn is_cgroup2(dir: &Path) -> bool {
    dir.join("cgroup.controllers").exists()
}

/// `/` for the root, `/system.slice/foo.service` below it.
fn cgroup_path(root: &Path, dir: &PathBuf) -> String {
    let rel = dir.strip_prefix(root).unwrap_or(dir);
    format!("/{}", rel.display())
}

fn attachment(cgroup_fd: i32, path: &str, attach_type: u32, flags: u32, id: u32) -> Option<Observed> {
    let attach_type_name = names::attach_type(attach_type).unwrap_or("unknown");
    let mut raw = json!({
        "prog_id":          id,
        "cgroup":           path,
        "attach_type":      attach_type,
        "attach_type_name": attach_type_name,
        "attach_flags":     flag_name(flags),
    });
    let kernel_ref = match sys::prog_fd_by_id(id).and_then(|f| sys::prog_brief(&f)) {
        Ok(b) => {
            raw["prog_tag"] = json!(b.tag);
            raw["name"] = json!(b.name);
            KernelRef::BpfProgTag(b.tag)
        }
        Err(e) => {
            // Detached and freed between the two calls, or out of the IDR
            // while attached: ask the cgroup again. One that is gone was
            // only a race.
            let still = sys::prog_query(cgroup_fd, attach_type, 0)
                .is_ok_and(|(_, ids)| ids.contains(&id));
            if !(still && e == libc::ENOENT) {
                return None;
            }
            raw["id_lookup"] = json!("ENOENT");
            KernelRef::Other(format!("bpf_prog_id:{id}"))
        }
    };
    Some(Observed {
        class: HookClass::BpfProg,
        kernel_ref,
        attach_point: Some(format!("{attach_type_name} {path}")),
        raw,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_paths_are_relative_to_the_root() {
        let root = Path::new("/sys/fs/cgroup");
        assert_eq!(cgroup_path(root, &root.to_path_buf()), "/");
        assert_eq!(
            cgroup_path(root, &root.join("system.slice/systemd-journald.service")),
            "/system.slice/systemd-journald.service"
        );
    }

    #[test]
    fn an_override_below_shadows_an_attachment() {
        let populated: Vec<String> = ["/guard/inside", "/guard/escape", "/other"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let effective = HashMap::from([
            (("/guard/inside".to_string(), 1), vec![10]),
            (("/guard/escape".to_string(), 1), vec![11]),
            (("/other".to_string(), 1), vec![]),
        ]);
        let mut guard = json!({"cgroup": "/guard", "attach_type": 1, "prog_id": 10});
        reach(&mut guard, &populated, &effective);
        assert_eq!(guard["processes_below"], 2);
        assert_eq!(guard["runs_for"], 1);
        assert_eq!(guard["shadowed_in"], json!(["/guard/escape"]));
        assert_eq!(guard["replaced_by"], json!([11]));

        let mut pass = json!({"cgroup": "/guard/escape", "attach_type": 1, "prog_id": 11});
        reach(&mut pass, &populated, &effective);
        assert_eq!(pass["runs_for"], 1);
        assert_eq!(pass["shadowed_in"], json!([]));

        let mut empty = json!({"cgroup": "/hgn", "attach_type": 1, "prog_id": 12});
        reach(&mut empty, &populated, &effective);
        assert_eq!(empty["processes_below"], 0);

        // `/guardian` isn't below `/guard`
        let populated = vec!["/guardian".to_string()];
        let mut guard = json!({"cgroup": "/guard", "attach_type": 1, "prog_id": 10});
        reach(&mut guard, &populated, &effective);
        assert_eq!(guard["processes_below"], 0);
    }

    #[test]
    fn attach_types_are_named() {
        for &t in CGROUP_ATTACH_TYPES {
            let n = names::attach_type(t).unwrap_or_else(|| panic!("attach type {t} unnamed"));
            assert!(n.starts_with("cgroup_"), "{t} is {n}");
        }
    }

    #[test]
    fn collects_or_skips() {
        match BpfCgroupAttach.collect() {
            Ok(_) | Err(CollectError::Skipped(_)) => {}
            Err(e) => panic!("{e:?}"),
        }
    }
}
