//! Tracepoint probes, from every `struct tracepoint` in kernel memory.
//!
//! A tracepoint calls the probes in its `funcs` array. Trace events
//! (`trace_event_raw_event_*`), perf (`perf_trace_*`) and BPF raw tracepoints
//! (`__bpf_trace_*`) register core-kernel probes; a module calling
//! `tracepoint_probe_register` registers its own code, which makes that module
//! the probe's owner. Nothing in tracefs or procfs lists the probes.
//!
//! The call site doesn't read `funcs` directly: it jumps through a static
//! call, which the kernel points at the only probe, or at the tracepoint's
//! iterator (`__traceiter_*`) when there are none or several. A static call
//! pointing anywhere else was patched to run code the probe list doesn't show.
//!
//! Tracepoints are found through `__start___tracepoints_ptrs` for the core
//! kernel and each module's `tracepoints_ptrs`, from both module walks, so a
//! hidden module's tracepoints are read too. One observation per (tracepoint,
//! probe); a tracepoint with no probes is reported only if its static call was
//! patched.

use std::collections::HashSet;

use huginn_core::{CollectError, Collector, HookClass, KernelRef, Observed, SourceGroup};
use serde_json::json;

use super::btf::BtfError;
use super::{CodeRef, Kmem};

const MAX_TRACEPOINTS: u64 = 1 << 16;
const MAX_PROBES: u64 = 4096;

/// `tracepoint_ptr_t`: a 32-bit offset from the entry on architectures with
/// PREL32 relocations, which are the ones huginn builds for.
const PTR_ENTRY: u64 = 4;

struct Layout {
    name: u64,
    /// `static_key_false` since 6.2, a plain `static_key` before.
    key_enabled: Option<u64>,
    static_call_key: Option<u64>,
    iterator: u64,
    funcs: u64,
    func_size: u64,
    func_func: u64,
    func_data: u64,
    func_prio: u64,
    /// Where a `__bpf_trace_*` probe's data holds its program: 6.10+ passes the
    /// `bpf_raw_tp_link`, older kernels the `bpf_prog` itself.
    raw_tp_link_prog: Option<u64>,
}

fn layout(k: &Kmem) -> Result<Layout, String> {
    let b = &k.btf;
    let e = |e: BtfError| e.to_string();
    Ok(Layout {
        name: b.offset_of("tracepoint", "name").map_err(e)?,
        key_enabled: b
            .offset_of("tracepoint", "key.key.enabled")
            .or_else(|_| b.offset_of("tracepoint", "key.enabled"))
            .ok(),
        static_call_key: b.offset_of("tracepoint", "static_call_key").ok(),
        iterator: b.offset_of("tracepoint", "iterator").map_err(e)?,
        funcs: b.offset_of("tracepoint", "funcs").map_err(e)?,
        func_size: b.struct_size("tracepoint_func").map_err(e)?,
        func_func: b.offset_of("tracepoint_func", "func").map_err(e)?,
        func_data: b.offset_of("tracepoint_func", "data").map_err(e)?,
        func_prio: b.offset_of("tracepoint_func", "prio").map_err(e)?,
        raw_tp_link_prog: b
            .has_member("bpf_raw_tp_link", "cookie")
            .then(|| b.offset_of("bpf_raw_tp_link", "link.prog").ok())
            .flatten(),
    })
}

#[derive(Debug)]
pub struct Tracepoint {
    pub addr: u64,
    pub name: String,
    /// The module that defines the tracepoint; `None` for the core kernel.
    pub module: Option<String>,
    pub key_enabled: Option<bool>,
    pub iterator: CodeRef,
    /// `None`: no static call (synthetic events).
    pub static_call: Option<CodeRef>,
    pub probes: Vec<Probe>,
}

impl Tracepoint {
    /// Where the kernel points the static call for these probes.
    fn expected_call(&self) -> &CodeRef {
        match self.probes.as_slice() {
            [only] => &only.func,
            _ => &self.iterator,
        }
    }

    pub fn static_call_matches(&self) -> Option<bool> {
        self.static_call
            .as_ref()
            .map(|c| c.addr == self.expected_call().addr)
    }
}

#[derive(Debug)]
pub struct Probe {
    pub func: CodeRef,
    pub data: u64,
    pub prio: i32,
    pub bpf_prog_id: Option<u32>,
}

/// Raw state of one tracepoint, before names are resolved.
struct Raw {
    key_enabled: Option<bool>,
    iterator: u64,
    static_call: Option<u64>,
    funcs: Vec<(u64, u64, i32)>,
}

impl Raw {
    fn call_matches(&self) -> bool {
        match (self.static_call, self.funcs.as_slice()) {
            (None, _) => true,
            (Some(c), [(only, _, _)]) => c == *only,
            (Some(c), _) => c == self.iterator,
        }
    }
}

pub fn walk(k: &Kmem) -> Result<(Vec<Tracepoint>, Vec<String>), String> {
    let l = layout(k)?;
    let start = k.global("__start___tracepoints_ptrs")?;
    let stop = k.global("__stop___tracepoints_ptrs")?;
    let mut tables = vec![(None, start, stop.saturating_sub(start) / PTR_ENTRY)];
    let walks = k.modules();
    let mut seen = HashSet::new();
    for m in [&walks.list, &walks.tree]
        .into_iter()
        .flatten()
        .flatten()
        .flatten()
    {
        if seen.insert(m.addr) && m.tracepoints.0 != 0 && m.tracepoints.1 != 0 {
            tables.push((
                Some(m.name.clone()),
                m.tracepoints.0,
                m.tracepoints.1 as u64,
            ));
        }
    }

    let mut out = Vec::new();
    let mut gaps = Vec::new();
    for (module, ptrs, count) in tables {
        let at = module.as_deref().unwrap_or("vmlinux");
        if count > MAX_TRACEPOINTS {
            gaps.push(format!(
                "{at}: {count} tracepoints, more than {MAX_TRACEPOINTS}"
            ));
            continue;
        }
        let mut buf = vec![0u8; (count * PTR_ENTRY) as usize];
        if let Err(e) = k.kcore.read(ptrs, &mut buf) {
            gaps.push(format!("{at}: tracepoint pointers at {ptrs:#x}: {e}"));
            continue;
        }
        for (i, off) in buf.chunks_exact(PTR_ENTRY as usize).enumerate() {
            let off = i32::from_le_bytes(off.try_into().unwrap()) as i64;
            let tp = (ptrs + i as u64 * PTR_ENTRY).wrapping_add_signed(off);
            match read_tracepoint(k, &l, tp, module.as_deref()) {
                Ok(Some(t)) => out.push(t),
                Ok(None) => {}
                Err(e) => gaps.push(format!("{at}: {e}")),
            }
        }
    }
    Ok((out, gaps))
}

fn read_raw(k: &Kmem, l: &Layout, tp: u64) -> Result<Raw, String> {
    let err = |e: std::io::Error| format!("tracepoint {tp:#x}: {e}");
    let key_enabled = match l.key_enabled {
        Some(off) => Some(k.kcore.u32(tp + off).map_err(err)? as i32 > 0),
        None => None,
    };
    let iterator = k.kcore.u64(tp + l.iterator).map_err(err)?;
    let static_call = match l.static_call_key {
        // static_call_key.func is the first member.
        Some(off) => match k.kcore.u64(tp + off).map_err(err)? {
            0 => None,
            key => Some(k.kcore.u64(key).map_err(err)?),
        },
        None => None,
    };
    let mut funcs = Vec::new();
    let array = k.kcore.u64(tp + l.funcs).map_err(err)?;
    if array != 0 {
        for i in 0..MAX_PROBES {
            let f = array + i * l.func_size;
            let ferr = |e: std::io::Error| format!("tracepoint {tp:#x} probe {i}: {e}");
            let func = k.kcore.u64(f + l.func_func).map_err(ferr)?;
            if func == 0 {
                break;
            }
            funcs.push((
                func,
                k.kcore.u64(f + l.func_data).map_err(ferr)?,
                k.kcore.u32(f + l.func_prio).map_err(ferr)? as i32,
            ));
        }
    }
    Ok(Raw {
        key_enabled,
        iterator,
        static_call,
        funcs,
    })
}

/// `None` for a tracepoint with no probes and an unpatched static call.
fn read_tracepoint(
    k: &Kmem,
    l: &Layout,
    tp: u64,
    module: Option<&str>,
) -> Result<Option<Tracepoint>, String> {
    let mut raw = read_raw(k, l, tp)?;
    // Probes and the static call change in separate steps: read again before
    // calling a mismatch real.
    if !raw.call_matches() {
        raw = read_raw(k, l, tp)?;
    }
    if raw.funcs.is_empty() && raw.call_matches() {
        return Ok(None);
    }
    let err = |e: std::io::Error| format!("tracepoint {tp:#x}: {e}");
    let name_ptr = k.kcore.u64(tp + l.name).map_err(err)?;
    let name = k.kcore.cstr_ptr(name_ptr, 256).map_err(err)?;
    let probes = raw
        .funcs
        .iter()
        .map(|&(func, data, prio)| {
            let func = k.resolve_code(func);
            let bpf_prog_id = func
                .function()
                .is_some_and(|f| f.starts_with("__bpf_trace_"))
                .then(|| bpf_prog(k, l, data))
                .flatten();
            Probe {
                func,
                data,
                prio,
                bpf_prog_id,
            }
        })
        .collect();
    Ok(Some(Tracepoint {
        addr: tp,
        name,
        module: module.map(str::to_string),
        key_enabled: raw.key_enabled,
        iterator: k.resolve_code(raw.iterator),
        static_call: raw.static_call.map(|c| k.resolve_code(c)),
        probes,
    }))
}

fn bpf_prog(k: &Kmem, l: &Layout, data: u64) -> Option<u32> {
    if data == 0 {
        return None;
    }
    let prog = match l.raw_tp_link_prog {
        Some(off) => k.kcore.u64(data + off).ok()?,
        None => data,
    };
    k.bpf_prog_id(prog).ok()
}

fn observations(t: &Tracepoint) -> Vec<Observed> {
    let base = json!({
        "tracepoint":          t.name,
        "tracepoint_addr":     format!("{:#x}", t.addr),
        "tracepoint_module":   t.module,
        "key_enabled":         t.key_enabled,
        "probes":              t.probes.len(),
        "static_call":         t.static_call.as_ref().map(CodeRef::display),
        "static_call_ref":     t.static_call.as_ref().map(CodeRef::to_json),
        "static_call_expected": t.static_call.as_ref().map(|_| t.expected_call().display()),
        "static_call_matches": t.static_call_matches(),
    });
    let obs = |kernel_ref, raw| Observed {
        class: HookClass::Tracepoint,
        kernel_ref,
        attach_point: Some(t.name.clone()),
        raw,
    };
    if t.probes.is_empty() {
        return vec![obs(KernelRef::Other(format!("tp:{}", t.name)), base)];
    }
    t.probes
        .iter()
        .map(|p| {
            let mut raw = base.clone();
            raw["probe"] = p.func.display().into();
            raw["probe_ref"] = p.func.to_json();
            raw["data"] = format!("{:#x}", p.data).into();
            raw["prio"] = p.prio.into();
            raw["bpf_prog_id"] = p.bpf_prog_id.into();
            obs(
                KernelRef::Other(format!("tp:{} {}", t.name, p.func.display())),
                raw,
            )
        })
        .collect()
}

pub struct KmemTracepoints;

impl Collector for KmemTracepoints {
    fn name(&self) -> &'static str {
        "kmem_tracepoints"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::Other
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        self.collect_with_gaps().map(|(o, _)| o)
    }
    fn collect_with_gaps(&self) -> Result<(Vec<Observed>, Vec<String>), CollectError> {
        let k = super::get()?;
        let (tps, gaps) = walk(k).map_err(CollectError::Skipped)?;
        Ok((tps.iter().flat_map(observations).collect(), gaps))
    }
}

#[cfg(test)]
mod tests {
    use super::super::Backing;
    use super::*;

    fn code(addr: u64, sym: &str, module: Option<&str>) -> CodeRef {
        CodeRef {
            addr,
            symbol: Some(sym.into()),
            module: module.map(String::from),
            backing: Backing::Kallsyms,
        }
    }

    fn tp(probes: &[CodeRef], call: u64) -> Tracepoint {
        Tracepoint {
            addr: 0xffffffff83000000,
            name: "sched_process_fork".into(),
            module: None,
            key_enabled: Some(!probes.is_empty()),
            iterator: code(0x1000, "__traceiter_sched_process_fork", None),
            static_call: Some(code(call, "x", None)),
            probes: probes
                .iter()
                .map(|f| Probe {
                    func: f.clone(),
                    data: 0,
                    prio: 10,
                    bpf_prog_id: None,
                })
                .collect(),
        }
    }

    #[test]
    fn static_call_goes_to_the_only_probe_or_the_iterator() {
        let a = code(0x2000, "hgn_tp", Some("hgn_hook"));
        let b = code(0x3000, "perf_trace_sched_process_fork", None);
        assert_eq!(
            tp(std::slice::from_ref(&a), 0x2000).static_call_matches(),
            Some(true)
        );
        assert_eq!(
            tp(std::slice::from_ref(&a), 0x1000).static_call_matches(),
            Some(false)
        );
        assert_eq!(
            tp(&[a.clone(), b], 0x1000).static_call_matches(),
            Some(true)
        );
        assert_eq!(tp(&[], 0x1000).static_call_matches(), Some(true));
        assert_eq!(tp(&[], 0x2000).static_call_matches(), Some(false));
    }

    #[test]
    fn one_observation_per_probe() {
        let a = code(0x2000, "hgn_tp", Some("hgn_hook"));
        let b = code(0x3000, "perf_trace_sched_process_fork", None);
        let obs = observations(&tp(&[a, b], 0x1000));
        assert_eq!(obs.len(), 2);
        assert_eq!(
            obs[0].kernel_ref,
            KernelRef::Other("tp:sched_process_fork hgn_tp [hgn_hook]".into())
        );
        assert_eq!(obs[0].raw["probe"], "hgn_tp [hgn_hook]");
        assert_eq!(obs[0].raw["probes"], 2);
        assert_eq!(obs[0].raw["static_call_matches"], true);
        assert_eq!(
            obs[1].raw["static_call_expected"],
            "__traceiter_sched_process_fork"
        );
    }

    #[test]
    fn patched_tracepoint_without_probes_is_reported() {
        let obs = observations(&tp(&[], 0x2000));
        assert_eq!(obs.len(), 1);
        assert_eq!(
            obs[0].kernel_ref,
            KernelRef::Other("tp:sched_process_fork".into())
        );
        assert_eq!(obs[0].raw["static_call_matches"], false);
        assert_eq!(obs[0].raw["probe"], serde_json::Value::Null);
    }

    #[test]
    fn raw_call_check_matches_the_kernel_rule() {
        let raw = |call, funcs: &[u64]| Raw {
            key_enabled: None,
            iterator: 0x1000,
            static_call: call,
            funcs: funcs.iter().map(|&f| (f, 0, 10)).collect(),
        };
        assert!(raw(Some(0x1000), &[]).call_matches());
        assert!(raw(Some(0x2000), &[0x2000]).call_matches());
        assert!(raw(Some(0x1000), &[0x2000, 0x3000]).call_matches());
        assert!(!raw(Some(0x2000), &[0x2000, 0x3000]).call_matches());
        assert!(raw(None, &[0x2000]).call_matches());
    }

    #[test]
    fn collects_or_skips() {
        match KmemTracepoints.collect() {
            Ok(_) | Err(CollectError::Skipped(_)) => {}
            Err(CollectError::Failed(e)) => panic!("unexpected Failed: {e}"),
        }
    }
}
