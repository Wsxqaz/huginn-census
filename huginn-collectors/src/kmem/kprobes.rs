//! Registered kprobes, from `kprobe_table` in kernel memory.
//!
//! `kprobes/list` prints this same hash table through a seq_file show function;
//! reading the table directly doesn't depend on that function. It also gives
//! what the list leaves out: the handlers each probe runs. Trace and BPF perf
//! kprobes run `kprobe_dispatcher`; a module calling `register_kprobe` runs its
//! own code, which makes that module the probe's owner.
//!
//! Several probes on one address hang off an aggregate probe (`aggr_pre_handler`)
//! through its `list`; like `kprobes/list`, each of them is reported, not the
//! aggregate. Keys match `tracefs_kprobes_list`: the function the probe address
//! falls in, with its module.

use huginn_core::{CollectError, Collector, HookClass, KernelRef, Observed, SourceGroup};
use serde_json::json;

use super::btf::BtfError;
use super::{CodeRef, Kmem};

/// KPROBE_TABLE_SIZE (1 << KPROBE_HASH_BITS), unchanged since 2.6.
const TABLE_SIZE: u64 = 64;
const MAX_PROBES: usize = 65536;

// include/linux/kprobes.h
const FLAG_GONE: u32 = 1;
const FLAG_DISABLED: u32 = 2;
const FLAG_OPTIMIZED: u32 = 4;
const FLAG_FTRACE: u32 = 8;

struct Layout {
    hlist: u64,
    list: u64,
    addr: u64,
    pre_handler: u64,
    post_handler: u64,
    flags: u64,
    /// Offset of `kp` in `struct kretprobe`, and its handlers.
    rp_kp: u64,
    rp_handler: u64,
    rp_entry_handler: u64,
    aggr_pre_handler: Option<u64>,
    pre_handler_kretprobe: Option<u64>,
}

fn layout(k: &Kmem) -> Result<Layout, String> {
    let b = &k.btf;
    let e = |e: BtfError| e.to_string();
    Ok(Layout {
        hlist: b.offset_of("kprobe", "hlist").map_err(e)?,
        list: b.offset_of("kprobe", "list").map_err(e)?,
        addr: b.offset_of("kprobe", "addr").map_err(e)?,
        pre_handler: b.offset_of("kprobe", "pre_handler").map_err(e)?,
        post_handler: b.offset_of("kprobe", "post_handler").map_err(e)?,
        flags: b.offset_of("kprobe", "flags").map_err(e)?,
        rp_kp: b.offset_of("kretprobe", "kp").map_err(e)?,
        rp_handler: b.offset_of("kretprobe", "handler").map_err(e)?,
        rp_entry_handler: b.offset_of("kretprobe", "entry_handler").map_err(e)?,
        aggr_pre_handler: k.syms().core_addr("aggr_pre_handler"),
        pre_handler_kretprobe: k.syms().core_addr("pre_handler_kretprobe"),
    })
}

#[derive(Debug)]
pub struct Probe {
    pub addr: u64,
    pub struct_addr: u64,
    pub at: CodeRef,
    pub ret: bool,
    pub flags: u32,
    pub aggregated: bool,
    pub pre_handler: Option<CodeRef>,
    pub post_handler: Option<CodeRef>,
    /// kretprobes: the return and entry handlers.
    pub handler: Option<CodeRef>,
    pub entry_handler: Option<CodeRef>,
}

pub fn walk(k: &Kmem) -> Result<(Vec<Probe>, Vec<String>), String> {
    let l = layout(k)?;
    let table = k.global("kprobe_table")?;
    let mut out = Vec::new();
    let mut gaps = Vec::new();
    for i in 0..TABLE_SIZE {
        let mut node = match k.kcore.u64(table + i * 8) {
            Ok(n) => n,
            Err(e) => {
                gaps.push(format!("kprobe_table[{i}]: {e}"));
                continue;
            }
        };
        while node != 0 {
            if out.len() >= MAX_PROBES {
                return Err(format!("more than {MAX_PROBES} kprobes, stopped"));
            }
            let p = node - l.hlist;
            if let Err(e) = read_slot(k, &l, p, &mut out) {
                gaps.push(e);
            }
            node = match k.kcore.u64(node) {
                Ok(n) => n,
                Err(e) => {
                    gaps.push(format!(
                        "kprobe_table[{i}] node {node:#x}: {e}; bucket cut short"
                    ));
                    break;
                }
            };
        }
    }
    Ok((out, gaps))
}

/// One hash-table entry: a probe, or an aggregate of the probes on one address.
fn read_slot(k: &Kmem, l: &Layout, p: u64, out: &mut Vec<Probe>) -> Result<(), String> {
    let err = |e: std::io::Error| format!("kprobe {p:#x}: {e}");
    let pre = k.kcore.u64(p + l.pre_handler).map_err(err)?;
    if l.aggr_pre_handler.is_some_and(|a| a == pre) {
        for node in super::list_nodes(&k.kcore, p + l.list, MAX_PROBES)? {
            out.push(read_probe(k, l, node - l.list, true)?);
        }
    } else {
        out.push(read_probe(k, l, p, false)?);
    }
    Ok(())
}

fn read_probe(k: &Kmem, l: &Layout, p: u64, aggregated: bool) -> Result<Probe, String> {
    let err = |e: std::io::Error| format!("kprobe {p:#x}: {e}");
    let code = |addr: u64| (addr != 0).then(|| k.resolve_code(addr));
    let addr = k.kcore.u64(p + l.addr).map_err(err)?;
    let pre = k.kcore.u64(p + l.pre_handler).map_err(err)?;
    let ret = l.pre_handler_kretprobe.is_some_and(|a| a == pre);
    let (handler, entry_handler) = if ret {
        let rp = p - l.rp_kp;
        (
            code(k.kcore.u64(rp + l.rp_handler).map_err(err)?),
            code(k.kcore.u64(rp + l.rp_entry_handler).map_err(err)?),
        )
    } else {
        (None, None)
    };
    Ok(Probe {
        addr,
        struct_addr: p,
        at: k.resolve_code(addr),
        ret,
        flags: k.kcore.u32(p + l.flags).map_err(err)?,
        aggregated,
        pre_handler: code(pre),
        post_handler: code(k.kcore.u64(p + l.post_handler).map_err(err)?),
        handler,
        entry_handler,
    })
}

/// The key `tracefs_kprobes_list` gives the same probe.
fn key(p: &Probe) -> KernelRef {
    match (p.at.function(), &p.at.module) {
        (Some(f), Some(m)) => KernelRef::Function(format!("{f} [{m}]")),
        (Some(f), None) => KernelRef::Function(f.to_string()),
        (None, _) => KernelRef::Other(format!("{:016x}", p.addr)),
    }
}

fn observed(p: &Probe) -> Observed {
    let disp = |c: &Option<CodeRef>| c.as_ref().map(CodeRef::display);
    let refj = |c: &Option<CodeRef>| c.as_ref().map(CodeRef::to_json);
    let offset = p.at.symbol.as_deref().and_then(|s| {
        s.split_once("+0x")
            .and_then(|(_, o)| u64::from_str_radix(o, 16).ok())
    });
    Observed {
        class: HookClass::Kprobe,
        kernel_ref: key(p),
        attach_point: p.at.function().map(str::to_string),
        raw: json!({
            "addr":              format!("{:#x}", p.addr),
            "kprobe":            format!("{:#x}", p.struct_addr),
            "type":              if p.ret { "kretprobe" } else { "kprobe" },
            "sym":               p.at.function(),
            "offset":            offset.unwrap_or(0),
            "module":            p.at.module,
            "gone":              p.flags & FLAG_GONE != 0,
            "disabled":          p.flags & FLAG_DISABLED != 0,
            "optimized":         p.flags & FLAG_OPTIMIZED != 0,
            "ftrace":            p.flags & FLAG_FTRACE != 0,
            "aggregated":        p.aggregated,
            "pre_handler":       disp(&p.pre_handler),
            "pre_handler_ref":   refj(&p.pre_handler),
            "post_handler":      disp(&p.post_handler),
            "post_handler_ref":  refj(&p.post_handler),
            "handler":           disp(&p.handler),
            "handler_ref":       refj(&p.handler),
            "entry_handler":     disp(&p.entry_handler),
            "entry_handler_ref": refj(&p.entry_handler),
        }),
    }
}

pub struct KmemKprobes;

impl Collector for KmemKprobes {
    fn name(&self) -> &'static str {
        "kmem_kprobes"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::Other
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        self.collect_with_gaps().map(|(o, _)| o)
    }
    fn collect_with_gaps(&self) -> Result<(Vec<Observed>, Vec<String>), CollectError> {
        let k = super::get()?;
        let (probes, gaps) = walk(k).map_err(CollectError::Skipped)?;
        Ok((probes.iter().map(observed).collect(), gaps))
    }
}

#[cfg(test)]
mod tests {
    use super::super::Backing;
    use super::*;

    fn code(sym: &str, module: Option<&str>) -> CodeRef {
        CodeRef {
            addr: 0xffffffff81000000,
            symbol: Some(sym.into()),
            module: module.map(String::from),
            backing: Backing::Kallsyms,
        }
    }

    fn probe(at: CodeRef, ret: bool) -> Probe {
        Probe {
            addr: 0xffffffff81000004,
            struct_addr: 0xffff888000003000,
            at,
            ret,
            flags: FLAG_DISABLED | FLAG_FTRACE,
            aggregated: false,
            pre_handler: Some(code("hgn_pre", Some("hgn_hook"))),
            post_handler: None,
            handler: None,
            entry_handler: None,
        }
    }

    /// Same keys and type names as tracefs_kprobes_list.
    #[test]
    fn keys_and_fields_match_kprobes_list() {
        let o = observed(&probe(code("do_unlinkat+0x4", None), false));
        assert_eq!(o.kernel_ref, KernelRef::Function("do_unlinkat".into()));
        assert_eq!(o.raw["type"], "kprobe");
        assert_eq!(o.raw["offset"], 4);
        assert_eq!(o.raw["disabled"], true);
        assert_eq!(o.raw["ftrace"], true);
        assert_eq!(o.raw["module"], serde_json::Value::Null);
        assert_eq!(o.raw["pre_handler"], "hgn_pre [hgn_hook]");

        let o = observed(&probe(code("nf_hook_slow", Some("nf_x")), true));
        assert_eq!(
            o.kernel_ref,
            KernelRef::Function("nf_hook_slow [nf_x]".into())
        );
        assert_eq!(o.raw["type"], "kretprobe");
        assert_eq!(o.raw["offset"], 0);
    }

    #[test]
    fn collects_or_skips() {
        match KmemKprobes.collect() {
            Ok(_) | Err(CollectError::Skipped(_)) => {}
            Err(CollectError::Failed(e)) => panic!("unexpected Failed: {e}"),
        }
    }
}
