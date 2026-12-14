//! What every view of a uprobe shares: its key, and the function it is on.
//!
//! The kernel keeps a uprobe by the probed file's inode and the offset in
//! it. tracefs, a perf event and a BPF link report a path instead, which is
//! stat-ed here to get the same key (`uprobe:inode 1234+0x3e2a0`). A path
//! that can't be stat-ed (deleted, or in another mount namespace) keys the
//! probe by the path itself (`uprobe:/tmp/x.so+0x3e2a0`), which no kernel
//! view shares.
//!
//! The device is left out of the key: a btrfs subvolume's files stat with a
//! device of their own, which is not the one in the kernel's superblock.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use huginn_core::KernelRef;
use serde_json::{Value, json};

use crate::elf;

pub fn key(ino: u64, offset: u64) -> KernelRef {
    KernelRef::Other(format!("uprobe:inode {ino}+{offset:#x}"))
}

/// d_path's mark on a file that was deleted or renamed over.
const DELETED: &str = " (deleted)";

/// The key for a uprobe a view reports by path, and whether the path is
/// one the kernel marked deleted.
pub fn key_for_path(path: &str, offset: u64) -> (KernelRef, bool) {
    key_for_path_in("", path, offset)
}

/// [`key_for_path`] for a path as a process sees it: `root` is its
/// `/proc/<pid>/root`, so a path in a container's mount namespace is
/// looked up there.
pub fn key_for_path_in(root: &str, path: &str, offset: u64) -> (KernelRef, bool) {
    if let Some(gone) = path.strip_suffix(DELETED) {
        return (KernelRef::Other(format!("uprobe:{gone}+{offset:#x}")), true);
    }
    match std::fs::metadata(format!("{root}{path}")) {
        Ok(md) => (key(md.ino(), offset), false),
        Err(_) => (KernelRef::Other(format!("uprobe:{path}+{offset:#x}")), false),
    }
}

/// Names the function at a file offset, reading each file once per scan.
#[derive(Default)]
pub struct Symbolizer {
    files: HashMap<PathBuf, Option<Vec<u8>>>,
}

impl Symbolizer {
    /// `symbol`, `symbol_offset` and, for functions that see secrets,
    /// `capability`, for an observation's raw fields. Empty when the file
    /// can't be read or has no symbol there.
    pub fn describe(&mut self, path: &str, offset: u64) -> Value {
        self.describe_in("", path, offset)
    }

    /// [`Symbolizer::describe`] for a path under a process's root.
    pub fn describe_in(&mut self, root: &str, path: &str, offset: u64) -> Value {
        let path = format!("{root}{}", path.strip_suffix(DELETED).unwrap_or(path));
        let data = self
            .files
            .entry(PathBuf::from(&path))
            .or_insert_with(|| read_small(Path::new(&path)));
        let Some(sym) = data.as_deref().and_then(|d| elf::symbol_in(d, offset)) else {
            return json!({});
        };
        json!({
            "symbol":        sym.name,
            "symbol_offset": sym.offset,
            "capability":    elf::capability(&sym.name),
        })
    }
}

fn read_small(path: &Path) -> Option<Vec<u8>> {
    let mut f = File::open(path).ok()?;
    if f.metadata().ok()?.len() > elf::MAX_FILE {
        return None;
    }
    let mut data = Vec::new();
    f.read_to_end(&mut data).ok()?;
    Some(data)
}

/// Copy `extra`'s fields into `raw`.
pub fn merge(raw: &mut Value, extra: Value) {
    if let (Some(r), Value::Object(e)) = (raw.as_object_mut(), extra) {
        r.extend(e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_key_by_inode() {
        let exe = std::env::current_exe().unwrap();
        let ino = std::fs::metadata(&exe).unwrap().ino();
        let (k, deleted) = key_for_path(exe.to_str().unwrap(), 0x10);
        assert_eq!(k, key(ino, 0x10));
        assert!(!deleted);
        let (k, deleted) = key_for_path("/nonexistent/x.so", 0x10);
        assert_eq!(k, KernelRef::Other("uprobe:/nonexistent/x.so+0x10".into()));
        assert!(!deleted);
        let (k, deleted) = key_for_path("/tmp/libssl.so.3 (deleted)", 0x3e2a0);
        assert_eq!(k, KernelRef::Other("uprobe:/tmp/libssl.so.3+0x3e2a0".into()));
        assert!(deleted);
    }

    #[test]
    fn unreadable_files_describe_nothing() {
        assert_eq!(Symbolizer::default().describe("/nonexistent", 0), json!({}));
    }
}
