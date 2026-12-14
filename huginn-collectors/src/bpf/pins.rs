//! BPF programs and links pinned in a bpffs (source group C: references
//! that keep a program alive outside any process).
//!
//! A pinned program or link needs no process to hold it, so huginn's fd
//! scan finds none and it used to show as `Orphan`. Each file under every
//! mounted bpffs is opened with `BPF_OBJ_GET`, which goes through the pin
//! itself, not the program or link IDR, and is asked what it is. The pin's
//! path becomes part of the hook: tools pin under their own directories
//! (`/sys/fs/bpf/cilium`, `/sys/fs/bpf/tc/globals`), which the catalog can
//! match.
//!
//! A pinned link is reported with its program, which it keeps loaded.
//! Maps are skipped. The kernel's own `maps.debug` and `progs.debug`
//! iterators at each mount's root are listed like any other pin.

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use huginn_core::{CollectError, Collector, HookClass, KernelRef, Observed, SourceGroup};
use serde_json::json;

use super::sys;

pub struct BpffsPins;

/// Files looked at, at most, across every mount.
const MAX_PINS: usize = 100_000;

impl Collector for BpffsPins {
    fn name(&self) -> &'static str {
        "bpffs_pins"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::C
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        let mountinfo = fs::read_to_string("/proc/self/mountinfo").map_err(CollectError::Failed)?;
        let mut out = Vec::new();
        let mut seen_files: HashSet<(u64, u64)> = HashSet::new();
        let mut looked = 0;
        for mount in sys::bpffs_mounts(&mountinfo) {
            let mut stack = vec![PathBuf::from(&mount)];
            while let Some(dir) = stack.pop() {
                for e in fs::read_dir(&dir).into_iter().flatten().flatten() {
                    let Ok(md) = e.metadata() else { continue };
                    // A bpffs mounted twice (bind mounts) shows the same files
                    if !seen_files.insert((md.dev(), md.ino())) {
                        continue;
                    }
                    if md.is_dir() {
                        stack.push(e.path());
                        continue;
                    }
                    looked += 1;
                    if looked > MAX_PINS {
                        return Ok(out);
                    }
                    out.extend(pin(&e.path()));
                }
            }
        }
        Ok(out)
    }
}

fn pin(path: &Path) -> Vec<Observed> {
    let Ok(fd) = sys::obj_get(path) else {
        return Vec::new();
    };
    let pin = path.display().to_string();
    match sys::fd_kind(&fd) {
        Some(("prog_id", _)) => sys::prog_brief(&fd)
            .map(|b| vec![prog_observation(&b, json!({ "pin": pin }))])
            .unwrap_or_default(),
        Some(("link_id", _)) => {
            let Ok((_, link_id, prog_id)) = sys::link_brief(&fd) else {
                return Vec::new();
            };
            let mut out = vec![Observed {
                class: HookClass::BpfLink,
                kernel_ref: KernelRef::BpfLinkId(link_id),
                attach_point: None,
                raw: json!({ "pin": pin, "link_id": link_id, "prog_id": prog_id }),
            }];
            // The link keeps its program loaded: the pin holds that too
            if let Ok(b) = sys::prog_fd_by_id(prog_id).and_then(|f| sys::prog_brief(&f)) {
                out.push(prog_observation(&b, json!({ "pin": pin, "via_link": link_id })));
            }
            out
        }
        _ => Vec::new(),
    }
}

fn prog_observation(b: &sys::ProgBrief, mut raw: serde_json::Value) -> Observed {
    raw["prog_id"] = json!(b.id);
    raw["prog_tag"] = json!(b.tag);
    raw["name"] = json!(b.name);
    Observed {
        class: HookClass::BpfProg,
        kernel_ref: KernelRef::BpfProgTag(b.tag.clone()),
        attach_point: None,
        raw,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_or_empty() {
        // Without root BPF_OBJ_GET is refused and nothing is found
        assert!(BpffsPins.collect().is_ok());
    }
}
