//! Registered ftrace callbacks, from `ftrace_ops_list` in kernel memory.
//!
//! `enabled_functions` says which functions are patched, but not by whom. Each
//! `struct ftrace_ops` on `ftrace_ops_list` carries the callback (`func`) and a
//! filter hash of the function addresses it patches, so walking the list names
//! the code behind each patched function: kprobes (`kprobe_ftrace_handler`),
//! BPF trampolines (direct calls), livepatch (`klp_ftrace_handler`), or a
//! module's own handler, which is how ftrace-based rootkits hook syscalls.
//!
//! One observation per (ops, patched function), keyed like `enabled_functions`
//! so both views merge on the same hook. An ops with an empty filter patches
//! every function and gets one observation of its own.

use huginn_core::{CollectError, Collector, HookClass, KernelRef, Observed, SourceGroup};
use serde_json::json;

use super::{CodeRef, Kmem};

const MAX_OPS: usize = 4096;
const MAX_FILTER_ENTRIES: usize = 65536;

struct Layout {
    next: u64,
    func: u64,
    flags: u64,
    func_hash: u64,
    trampoline: Option<u64>,
    filter_hash: u64,
    size_bits: u64,
    buckets: u64,
    count: u64,
    entry_hlist: u64,
    entry_ip: u64,
    entry_direct: Option<u64>,
    fl_enabled: Option<u64>,
}

fn layout(k: &Kmem) -> Result<Layout, String> {
    let b = &k.btf;
    let e = |e: super::btf::BtfError| e.to_string();
    Ok(Layout {
        next: b.offset_of("ftrace_ops", "next").map_err(e)?,
        func: b.offset_of("ftrace_ops", "func").map_err(e)?,
        flags: b.offset_of("ftrace_ops", "flags").map_err(e)?,
        func_hash: b.offset_of("ftrace_ops", "func_hash").map_err(e)?,
        trampoline: b.offset_of("ftrace_ops", "trampoline").ok(),
        filter_hash: b.offset_of("ftrace_ops_hash", "filter_hash").map_err(e)?,
        size_bits: b.offset_of("ftrace_hash", "size_bits").map_err(e)?,
        buckets: b.offset_of("ftrace_hash", "buckets").map_err(e)?,
        count: b.offset_of("ftrace_hash", "count").map_err(e)?,
        entry_hlist: b.offset_of("ftrace_func_entry", "hlist").map_err(e)?,
        entry_ip: b.offset_of("ftrace_func_entry", "ip").map_err(e)?,
        entry_direct: b.offset_of("ftrace_func_entry", "direct").ok(),
        fl_enabled: b.enum_value("FTRACE_OPS_FL_ENABLED").map(|v| v as u64),
    })
}

#[derive(Debug)]
pub struct Ops {
    pub addr: u64,
    pub func: CodeRef,
    pub flags: u64,
    pub enabled: Option<bool>,
    pub trampoline: Option<CodeRef>,
    /// `None`: empty filter, the ops patches every function.
    pub filter: Option<Vec<FilterEntry>>,
}

#[derive(Debug)]
pub struct FilterEntry {
    pub ip: CodeRef,
    pub direct: Option<CodeRef>,
}

/// Walk `ftrace_ops_list`. Returns the ops read and any parts that could not be.
pub fn walk(k: &Kmem) -> Result<(Vec<Ops>, Vec<String>), String> {
    let l = layout(k)?;
    let list = k.global("ftrace_ops_list")?;
    let end = k.global("ftrace_list_end")?;
    let empty_hash = k.global("empty_hash").ok();

    let mut out = Vec::new();
    let mut gaps = Vec::new();
    let mut cur = k
        .kcore
        .u64(list)
        .map_err(|e| format!("ftrace_ops_list: {e}"))?;
    while cur != end && cur != 0 {
        if out.len() >= MAX_OPS {
            gaps.push(format!("more than {MAX_OPS} ftrace_ops, stopped"));
            break;
        }
        match read_ops(k, &l, cur, empty_hash) {
            Ok(ops) => out.push(ops),
            Err(e) => gaps.push(e),
        }
        cur = match k.kcore.u64(cur + l.next) {
            Ok(n) => n,
            Err(e) => {
                gaps.push(format!("ftrace_ops {cur:#x}: next: {e}; list cut short"));
                break;
            }
        };
    }
    Ok((out, gaps))
}

fn read_ops(k: &Kmem, l: &Layout, addr: u64, empty_hash: Option<u64>) -> Result<Ops, String> {
    let err = |e: std::io::Error| format!("ftrace_ops {addr:#x}: {e}");
    let func = k.kcore.u64(addr + l.func).map_err(err)?;
    let flags = k.kcore.u64(addr + l.flags).map_err(err)?;
    let trampoline = match l.trampoline {
        Some(off) => match k.kcore.u64(addr + off).map_err(err)? {
            0 => None,
            t => Some(k.resolve_code(t)),
        },
        None => None,
    };
    let func_hash = k.kcore.u64(addr + l.func_hash).map_err(err)?;
    let filter = if func_hash == 0 {
        None
    } else {
        let hash = k.kcore.u64(func_hash + l.filter_hash).map_err(err)?;
        if hash == 0 || Some(hash) == empty_hash {
            None
        } else {
            read_hash(k, l, hash)?
        }
    };
    Ok(Ops {
        addr,
        func: k.resolve_code(func),
        flags,
        enabled: l.fl_enabled.map(|bit| flags & bit != 0),
        trampoline,
        filter,
    })
}

/// Entries of a `struct ftrace_hash`; `None` if it is empty.
fn read_hash(k: &Kmem, l: &Layout, hash: u64) -> Result<Option<Vec<FilterEntry>>, String> {
    let err = |e: std::io::Error| format!("ftrace_hash {hash:#x}: {e}");
    let count = k.kcore.u64(hash + l.count).map_err(err)?;
    if count == 0 {
        return Ok(None);
    }
    let size_bits = k.kcore.u64(hash + l.size_bits).map_err(err)?;
    if size_bits > 20 {
        return Err(format!(
            "ftrace_hash {hash:#x}: implausible size_bits {size_bits}"
        ));
    }
    let buckets = k.kcore.u64(hash + l.buckets).map_err(err)?;
    let mut entries = Vec::new();
    for i in 0..(1u64 << size_bits) {
        // hlist_head { first } then hlist_node { next, pprev }: both start with the
        // forward pointer.
        let mut node = k.kcore.u64(buckets + i * 8).map_err(err)?;
        while node != 0 {
            if entries.len() >= MAX_FILTER_ENTRIES {
                return Err(format!(
                    "ftrace_hash {hash:#x}: over {MAX_FILTER_ENTRIES} entries"
                ));
            }
            let entry = node - l.entry_hlist;
            let ip = k.kcore.u64(entry + l.entry_ip).map_err(err)?;
            let direct = match l.entry_direct {
                Some(off) => match k.kcore.u64(entry + off).map_err(err)? {
                    0 => None,
                    d => Some(k.resolve_code(d)),
                },
                None => None,
            };
            entries.push(FilterEntry {
                ip: k.resolve_code(ip),
                direct,
            });
            node = k.kcore.u64(node).map_err(err)?;
        }
    }
    Ok(Some(entries))
}

fn observations(ops: &Ops) -> Vec<Observed> {
    let base = json!({
        "ops": format!("{:#x}", ops.addr),
        "callback": ops.func.display(),
        "callback_ref": ops.func.to_json(),
        "flags": format!("{:#x}", ops.flags),
        "enabled": ops.enabled,
        "trampoline": ops.trampoline.as_ref().map(CodeRef::display),
    });
    let Some(filter) = &ops.filter else {
        let mut raw = base;
        raw["filter"] = "all".into();
        return vec![Observed {
            class: HookClass::Ftrace,
            kernel_ref: KernelRef::Other(format!(
                "ftrace_ops_all:{}",
                ops.func.function().unwrap_or("unnamed")
            )),
            attach_point: Some("all functions".into()),
            raw,
        }];
    };
    filter
        .iter()
        .map(|f| {
            let mut raw = base.clone();
            raw["filter"] = "list".into();
            raw["filter_size"] = filter.len().into();
            raw["ip"] = f.ip.display().into();
            raw["direct"] = f.direct.as_ref().map(CodeRef::display).into();
            let kernel_ref = match f.ip.function() {
                Some(func) => KernelRef::Function(func.to_string()),
                None => KernelRef::Other(format!("ftrace_ip:{}", f.ip.display())),
            };
            Observed {
                class: HookClass::Ftrace,
                kernel_ref,
                attach_point: f.ip.function().map(str::to_string),
                raw,
            }
        })
        .collect()
}

pub struct KmemFtraceOps;

impl Collector for KmemFtraceOps {
    fn name(&self) -> &'static str {
        "kmem_ftrace_ops"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::Other
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        self.collect_with_gaps().map(|(o, _)| o)
    }
    fn collect_with_gaps(&self) -> Result<(Vec<Observed>, Vec<String>), CollectError> {
        let k = super::get()?;
        let (ops, gaps) = walk(k).map_err(CollectError::Skipped)?;
        Ok((ops.iter().flat_map(observations).collect(), gaps))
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

    #[test]
    fn one_observation_per_patched_function() {
        let ops = Ops {
            addr: 0xffff888000001000,
            func: code("fh_thunk", Some("rk")),
            flags: 1,
            enabled: Some(true),
            trampoline: None,
            filter: Some(vec![
                FilterEntry {
                    ip: code("__x64_sys_kill+0x4", None),
                    direct: None,
                },
                FilterEntry {
                    ip: code("do_unlinkat+0x4", None),
                    direct: None,
                },
            ]),
        };
        let obs = observations(&ops);
        assert_eq!(obs.len(), 2);
        assert_eq!(
            obs[0].kernel_ref,
            KernelRef::Function("__x64_sys_kill".into())
        );
        assert_eq!(obs[0].raw["callback"], "fh_thunk [rk]");
        assert_eq!(obs[1].raw["ip"], "do_unlinkat+0x4");
        assert_eq!(obs[1].raw["filter_size"], 2);
    }

    #[test]
    fn empty_filter_is_one_all_functions_hook() {
        let ops = Ops {
            addr: 0xffff888000001000,
            func: code("function_trace_call", None),
            flags: 1,
            enabled: Some(true),
            trampoline: None,
            filter: None,
        };
        let obs = observations(&ops);
        assert_eq!(obs.len(), 1);
        assert_eq!(
            obs[0].kernel_ref,
            KernelRef::Other("ftrace_ops_all:function_trace_call".into())
        );
        assert_eq!(obs[0].raw["filter"], "all");
    }
}
