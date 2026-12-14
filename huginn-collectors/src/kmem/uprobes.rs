//! uprobes, from the kernel's own table of them in memory.
//!
//! Every uprobe is a `struct uprobe` in `uprobes_tree`, keyed by the probed
//! file's inode and the offset in it, with the list of consumers that run
//! when a process hits it. There is no user-space listing of that tree:
//! tracefs lists the uprobes it made, a perf event fd or a BPF link names
//! its own, and a uprobe a module registers with `uprobe_register()` shows
//! up nowhere else. This is the one view that sees them all.
//!
//! Each consumer's handler names who placed the probe:
//! - `uprobe_dispatcher`: a trace uprobe, made through tracefs or for a
//!   perf event (bpftrace, libbpf's `attach_uprobe`, Aya);
//! - `uprobe_multi_link_handler`: a BPF `uprobe_multi` link;
//! - a function in a module: that module (and its owner);
//! - code kallsyms can't name: `UnbackedCode`.
//!
//! A probe is keyed by inode and offset ([`uprobe::key`]), the key the
//! other views get by stat-ing the path they report. The path is looked up
//! in the processes' memory maps, which name each mapped file and its
//! inode; a file no process maps has no path here, and a probe on it can't
//! be hit until something maps it again. One whose file was also deleted or
//! renamed over (`nlink` 0) never will be: nothing can map it again.

use std::collections::{HashMap, HashSet};

use huginn_core::{CollectError, Collector, HookClass, Observed, SourceGroup};
use serde_json::json;

use super::{CodeRef, Kmem};
use crate::uprobe::{self, Symbolizer};

/// uprobes walked at most
const MAX_UPROBES: usize = 100_000;
/// Consumers of one uprobe read at most
const MAX_CONSUMERS: usize = 1024;

#[derive(Debug, Clone)]
pub struct Consumer {
    pub handler: Option<CodeRef>,
    pub ret_handler: Option<CodeRef>,
}

#[derive(Debug, Clone)]
pub struct Uprobe {
    pub ino: u64,
    /// `major:minor` of the superblock
    pub dev: String,
    /// 0 once the file is deleted (or replaced by a rename over it):
    /// processes that mapped it before still hit the probe, new ones map
    /// the new file and don't.
    pub nlink: Option<u32>,
    pub offset: u64,
    pub ref_ctr_offset: u64,
    pub consumers: Vec<Consumer>,
}

struct Layout {
    node: u64,
    inode: u64,
    offset: u64,
    ref_ctr: u64,
    i_ino: u64,
    i_sb: u64,
    s_dev: u64,
    i_nlink: Option<u64>,
    consumers: u64,
    /// `cons_node` (a list, 6.12+) or `next` (a chain, before)
    cons_list: Option<u64>,
    cons_next: Option<u64>,
    handler: u64,
    ret_handler: Option<u64>,
}

fn layout(k: &Kmem) -> Result<Layout, String> {
    let b = &k.btf;
    let off = |s: &str, m: &str| b.offset_of(s, m).map_err(|e| format!("{s}.{m}: {e}"));
    Ok(Layout {
        node: off("uprobe", "rb_node")?,
        inode: off("uprobe", "inode")?,
        offset: off("uprobe", "offset")?,
        ref_ctr: off("uprobe", "ref_ctr_offset")?,
        i_ino: off("inode", "i_ino")?,
        i_sb: off("inode", "i_sb")?,
        s_dev: off("super_block", "s_dev")?,
        i_nlink: off("inode", "i_nlink").or_else(|_| off("inode", "__i_nlink")).ok(),
        consumers: off("uprobe", "consumers")?,
        cons_list: off("uprobe_consumer", "cons_node").ok(),
        cons_next: off("uprobe_consumer", "next").ok(),
        handler: off("uprobe_consumer", "handler")?,
        ret_handler: off("uprobe_consumer", "ret_handler").ok(),
    })
}

pub fn walk(k: &Kmem) -> Result<(Vec<Uprobe>, Vec<String>), String> {
    let b = &k.btf;
    if !b.has_struct("uprobe") {
        return Err("kernel has no uprobes (CONFIG_UPROBES off)".into());
    }
    let l = layout(k)?;
    let e = |e: super::btf::BtfError| e.to_string();
    let root = k.global("uprobes_tree")? + b.offset_of("rb_root", "rb_node").map_err(e)?;
    let left = b.offset_of("rb_node", "rb_left").map_err(e)?;
    let right = b.offset_of("rb_node", "rb_right").map_err(e)?;
    let mut stack = vec![k.kcore.u64(root).map_err(|e| format!("uprobes_tree: {e}"))?];
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut gaps = Vec::new();
    while let Some(node) = stack.pop() {
        if node == 0 {
            continue;
        }
        if !seen.insert(node) || seen.len() > MAX_UPROBES {
            return Err(format!("uprobes_tree loops or is too large at {node:#x}"));
        }
        let err = |e: std::io::Error| format!("uprobe node {node:#x}: {e}");
        stack.push(k.kcore.u64(node + left).map_err(err)?);
        stack.push(k.kcore.u64(node + right).map_err(err)?);
        match read_uprobe(k, &l, node - l.node) {
            Ok(u) => out.push(u),
            Err(g) => gaps.push(g),
        }
    }
    Ok((out, gaps))
}

fn read_uprobe(k: &Kmem, l: &Layout, up: u64) -> Result<Uprobe, String> {
    let kc = &k.kcore;
    let err = |e: std::io::Error| format!("uprobe {up:#x}: {e}");
    let inode = kc.u64(up + l.inode).map_err(err)?;
    let ino = kc.u64(inode + l.i_ino).map_err(err)?;
    let sb = kc.u64(inode + l.i_sb).map_err(err)?;
    let s_dev = kc.u32(sb + l.s_dev).map_err(err)?;
    let nlink = match l.i_nlink {
        Some(o) => Some(kc.u32(inode + o).map_err(err)?),
        None => None,
    };
    let offset = kc.u64(up + l.offset).map_err(err)?;
    let ref_ctr_offset = kc.u64(up + l.ref_ctr).map_err(err)?;

    let consumer_addrs: Vec<u64> = match (l.cons_list, l.cons_next) {
        (Some(node), _) => super::list_nodes(kc, up + l.consumers, MAX_CONSUMERS)?
            .into_iter()
            .map(|n| n - node)
            .collect(),
        (None, Some(next)) => {
            let mut v = Vec::new();
            let mut c = kc.u64(up + l.consumers).map_err(err)?;
            while c != 0 && v.len() < MAX_CONSUMERS {
                v.push(c);
                c = kc.u64(c + next).map_err(err)?;
            }
            v
        }
        _ => return Err("uprobe_consumer has neither cons_node nor next".into()),
    };
    let code = |a: u64| (a != 0).then(|| k.resolve_code(a));
    let mut consumers = Vec::new();
    for c in consumer_addrs {
        let handler = kc.u64(c + l.handler).map_err(err)?;
        let ret = match l.ret_handler {
            Some(o) => kc.u64(c + o).map_err(err)?,
            None => 0,
        };
        consumers.push(Consumer {
            handler: code(handler),
            ret_handler: code(ret),
        });
    }
    Ok(Uprobe {
        ino,
        dev: format!("{}:{}", s_dev >> 20, s_dev & 0xfffff),
        nlink,
        offset,
        ref_ctr_offset,
        consumers,
    })
}

/// Who a consumer's handler says placed the probe.
pub fn consumer_kind(c: &Consumer) -> &'static str {
    let f = c
        .handler
        .as_ref()
        .or(c.ret_handler.as_ref())
        .and_then(|h| h.function().map(str::to_string));
    match f.as_deref() {
        Some("uprobe_dispatcher") => "trace_uprobe",
        Some("uprobe_multi_link_handler") | Some("uprobe_multi_link_ret_handler") => {
            "bpf_uprobe_multi"
        }
        _ if c.handler.iter().chain(&c.ret_handler).any(|h| h.module.is_some()) => "module",
        _ => "other",
    }
}

/// The path of each mapped file, by inode, from every process's memory
/// maps (`/proc/<pid>/maps`: address, perms, offset, dev, inode, path). A
/// file deleted or renamed over since it was mapped reads `path (deleted)`.
pub fn mapped_paths() -> HashMap<u64, String> {
    let mut out = HashMap::new();
    for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        if !entry.file_name().to_str().is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit())) {
            continue;
        }
        let Ok(maps) = std::fs::read_to_string(entry.path().join("maps")) else {
            continue;
        };
        parse_maps(&maps, &mut out);
    }
    out
}

fn parse_maps(maps: &str, out: &mut HashMap<u64, String>) {
    for line in maps.lines() {
        let mut f = line.splitn(6, ' ');
        let (Some(_), Some(_), Some(_), Some(_), Some(ino)) =
            (f.next(), f.next(), f.next(), f.next(), f.next())
        else {
            continue;
        };
        let Ok(ino) = ino.parse::<u64>() else { continue };
        let path = f.next().unwrap_or("").trim_start();
        if ino != 0 && path.starts_with('/') {
            out.entry(ino).or_insert_with(|| path.to_string());
        }
    }
}

fn observed(u: &Uprobe, paths: &HashMap<u64, String>, syms: &mut Symbolizer) -> Observed {
    let path = paths.get(&u.ino);
    let consumers: Vec<_> = u
        .consumers
        .iter()
        .map(|c| {
            json!({
                "kind":            consumer_kind(c),
                "handler":         c.handler.as_ref().map(CodeRef::display),
                "handler_ref":     c.handler.as_ref().map(CodeRef::to_json),
                "ret_handler":     c.ret_handler.as_ref().map(CodeRef::display),
                "ret_handler_ref": c.ret_handler.as_ref().map(CodeRef::to_json),
            })
        })
        .collect();
    let mut raw = json!({
        "ino":            u.ino,
        "dev":            u.dev,
        "nlink":          u.nlink,
        "offset":         u.offset,
        "ref_ctr_offset": u.ref_ctr_offset,
        "path":           path,
        // Some process has the file mapped, so the probe can be hit
        "mapped":         path.is_some(),
        "consumers":      consumers,
    });
    if let Some(p) = path {
        uprobe::merge(&mut raw, syms.describe(p, u.offset));
    }
    Observed {
        class: HookClass::Uprobe,
        kernel_ref: uprobe::key(u.ino, u.offset),
        attach_point: path.cloned(),
        raw,
    }
}

pub struct KmemUprobes;

impl Collector for KmemUprobes {
    fn name(&self) -> &'static str {
        "kmem_uprobes"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::Other
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        self.collect_with_gaps().map(|(o, _)| o)
    }
    fn collect_with_gaps(&self) -> Result<(Vec<Observed>, Vec<String>), CollectError> {
        let k = super::get()?;
        let (probes, gaps) = super::settled(|| walk(k)).map_err(CollectError::Skipped)?;
        let paths = mapped_paths();
        let mut syms = Symbolizer::default();
        Ok((probes.iter().map(|u| observed(u, &paths, &mut syms)).collect(), gaps))
    }
}

#[cfg(test)]
mod tests {
    use super::super::Backing;
    use super::*;
    use huginn_core::KernelRef;

    fn code(sym: &str, module: Option<&str>) -> CodeRef {
        CodeRef {
            addr: 0xffffffff81000000,
            symbol: Some(sym.into()),
            module: module.map(String::from),
            backing: Backing::Kallsyms,
        }
    }

    #[test]
    fn consumers_name_who_placed_the_probe() {
        let c = |h: CodeRef| Consumer { handler: Some(h), ret_handler: None };
        assert_eq!(consumer_kind(&c(code("uprobe_dispatcher", None))), "trace_uprobe");
        assert_eq!(consumer_kind(&c(code("uprobe_multi_link_handler", None))), "bpf_uprobe_multi");
        assert_eq!(consumer_kind(&c(code("hgn_up_handler", Some("hgn_hook")))), "module");
        assert_eq!(consumer_kind(&c(code("something_else", None))), "other");
    }

    #[test]
    fn keyed_by_inode_and_offset() {
        let u = Uprobe {
            ino: 1234,
            dev: "0:35".into(),
            nlink: Some(1),
            offset: 0x3e2a0,
            ref_ctr_offset: 0,
            consumers: vec![],
        };
        let paths = HashMap::from([(1234, "/usr/lib/libssl.so.3".to_string())]);
        let mut syms = Symbolizer::default();
        let o = observed(&u, &paths, &mut syms);
        assert_eq!(o.kernel_ref, KernelRef::Other("uprobe:inode 1234+0x3e2a0".into()));
        assert_eq!(o.attach_point.as_deref(), Some("/usr/lib/libssl.so.3"));
        assert_eq!(o.raw["path"], "/usr/lib/libssl.so.3");
        assert_eq!(o.raw["mapped"], true);
        let o = observed(&u, &HashMap::new(), &mut syms);
        assert_eq!(o.raw["mapped"], false);
        assert!(o.attach_point.is_none());
    }

    #[test]
    fn maps_name_files_by_inode() {
        let maps = "\
55d0c0a00000-55d0c0a2e000 r--p 00000000 fd:01 1311 /usr/bin/bash
7f1c2c000000-7f1c2c021000 rw-p 00000000 00:00 0 
7f1c2d200000-7f1c2d2a0000 r-xp 00020000 00:23 77 /tmp/hgn/libssl.so.3 (deleted)
7ffd5a1f0000-7ffd5a211000 rw-p 00000000 00:00 0                          [stack]
";
        let mut out = HashMap::new();
        parse_maps(maps, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(out[&1311], "/usr/bin/bash");
        assert_eq!(out[&77], "/tmp/hgn/libssl.so.3 (deleted)");
    }

    #[test]
    fn collects_or_skips() {
        match KmemUprobes.collect() {
            Ok(_) | Err(CollectError::Skipped(_)) => {}
            Err(e) => panic!("{e:?}"),
        }
    }
}
