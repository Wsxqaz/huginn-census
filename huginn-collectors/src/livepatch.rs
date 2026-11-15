//! Livepatch patches from /sys/kernel/livepatch/ (kernel/livepatch/core.c).
//!
//! Each directory entry under /sys/kernel/livepatch/ names a loaded patch
//! module.  The files `enabled`, `transition`, and `replace` are always
//! present.  World-readable; no extra privilege needed.

use std::fs;

use huginn_core::{CollectError, Collector, HookClass, KernelRef, Observed, SourceGroup};
use serde_json::json;

const LIVEPATCH_DIR: &str = "/sys/kernel/livepatch";

pub struct SysLivepatch;

impl Collector for SysLivepatch {
    fn name(&self) -> &'static str {
        "sys_livepatch"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::Other
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        let entries = match fs::read_dir(LIVEPATCH_DIR) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // CONFIG_LIVEPATCH not compiled in, or no patches ever loaded.
                return Err(CollectError::Skipped(
                    "sys_livepatch: /sys/kernel/livepatch not found (kernel may lack CONFIG_LIVEPATCH)".into(),
                ));
            }
            Err(e) => return Err(CollectError::Failed(e)),
        };

        let mut out = Vec::new();
        for entry in entries {
            let entry = entry.map_err(CollectError::Failed)?;
            let ft = entry.file_type().map_err(CollectError::Failed)?;
            if !ft.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let base = entry.path();

            let enabled = read_sysfs_bool(base.join("enabled").to_str().unwrap_or(""));
            let transition = read_sysfs_bool(base.join("transition").to_str().unwrap_or(""));
            let replace = read_sysfs_bool(base.join("replace").to_str().unwrap_or(""));

            out.push(Observed {
                class: HookClass::Livepatch,
                kernel_ref: KernelRef::Module(name.clone()),
                attach_point: None,
                raw: json!({
                    "name":       name,
                    "enabled":    enabled,
                    "transition": transition,
                    "replace":    replace,
                }),
            });
        }

        Ok(out)
    }
}

/// Read a sysfs file that contains "0\n" or "1\n" and return bool, or None.
fn read_sysfs_bool(path: &str) -> Option<bool> {
    fs::read_to_string(path).ok().map(|s| s.trim() == "1")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_or_skips() {
        // On a host without CONFIG_LIVEPATCH the dir is absent → Skipped.
        // On one with no patches loaded the dir is empty → Ok([]).
        // Either is fine.
        match SysLivepatch.collect() {
            Ok(_) => {}
            Err(CollectError::Skipped(_)) => {}
            Err(CollectError::Failed(e)) => panic!("unexpected Failed: {e}"),
        }
    }
}
