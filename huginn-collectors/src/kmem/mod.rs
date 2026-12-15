//! Kernel-memory collectors: walk kernel structures that have no user-space API,
//! or whose API is the same code path a rootkit would hook.
//!
//! Each walker reads `/proc/kcore` (read-only), finds globals through
//! `/proc/kallsyms`, and takes every struct layout from the running kernel's BTF
//! (`/sys/kernel/btf/vmlinux`), so no offsets are compiled in. Lists are read
//! while the kernel changes them, so every walk is bounded and checks its links.
//!
//! Requirements: root (CAP_SYS_RAWIO), `CONFIG_PROC_KCORE`, `CONFIG_DEBUG_INFO_BTF`,
//! `CONFIG_KALLSYMS_ALL`, and lockdown below `confidentiality`. Without them each
//! collector is reported as skipped.

pub mod btf;
pub mod ftrace;
pub mod kcore;
pub mod kprobes;
pub mod ksyms;
pub mod livepatch;
pub mod lsm;
pub mod modules;
pub mod netfilter;
pub mod notifiers;
pub mod sockets;
pub mod text_entry;
pub mod tracepoints;
pub mod uprobes;

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use huginn_core::CollectError;
use serde_json::{Value, json};

use btf::Btf;
use kcore::Kcore;
use ksyms::Ksyms;

pub struct Kmem {
    pub kcore: Kcore,
    pub btf: Btf,
    tables: Mutex<Tables>,
    module_btf: Mutex<HashMap<String, Result<&'static Btf, String>>>,
}

/// What changes while the kernel runs: kallsyms gains and loses symbols as
/// BPF programs, trampolines and modules come and go (a trampoline is rebuilt
/// at a new address whenever a program attaches to or leaves its function),
/// and modules load. Read again for each scan, so a long-running process
/// doesn't find a trampoline built since its first scan "in no module and
/// with no symbol".
struct Tables {
    scan: u64,
    syms: Arc<Ksyms>,
    modules: Option<Arc<modules::ModuleWalk>>,
    /// The kernel's `bpf_kallsyms` list, walked once per scan, and once more
    /// on the first address it doesn't cover
    bpf_ksyms: Option<Arc<Vec<BpfKsym>>>,
    bpf_ksyms_rewalked: bool,
}

impl Tables {
    fn refresh(&mut self, scan: u64, load: impl FnOnce() -> std::io::Result<Ksyms>) {
        if self.scan == scan {
            return;
        }
        if let Ok(syms) = load() {
            self.syms = Arc::new(syms);
        }
        self.modules = None;
        self.bpf_ksyms = None;
        self.bpf_ksyms_rewalked = false;
        self.scan = scan;
    }
}

static KMEM: OnceLock<Result<Kmem, String>> = OnceLock::new();

/// The shared reader, opened once per process (its symbol and module tables
/// are read again for each scan). Errors become `Skipped`.
pub fn get() -> Result<&'static Kmem, CollectError> {
    KMEM.get_or_init(open)
        .as_ref()
        .map_err(|e| CollectError::Skipped(e.clone()))
}

fn open() -> Result<Kmem, String> {
    if let Ok(mode) = fs::read_to_string("/sys/kernel/security/lockdown")
        && mode.contains("[confidentiality]")
    {
        return Err("kernel lockdown=confidentiality blocks /proc/kcore".into());
    }
    let kcore = Kcore::open("/proc/kcore").map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => "/proc/kcore not present (CONFIG_PROC_KCORE off)".into(),
        std::io::ErrorKind::PermissionDenied => {
            "/proc/kcore: permission denied (needs root with CAP_SYS_RAWIO)".into()
        }
        _ => format!("/proc/kcore: {e}"),
    })?;
    let data = fs::read("/sys/kernel/btf/vmlinux")
        .map_err(|e| format!("/sys/kernel/btf/vmlinux: {e} (CONFIG_DEBUG_INFO_BTF off?)"))?;
    let btf = Btf::parse(&data).map_err(|e| e.to_string())?;
    let syms = Ksyms::load().map_err(|e| e.to_string())?;
    Ok(Kmem {
        kcore,
        btf,
        tables: Mutex::new(Tables {
            scan: huginn_core::scan::scan_number(),
            syms: Arc::new(syms),
            modules: None,
            bpf_ksyms: None,
            bpf_ksyms_rewalked: false,
        }),
        module_btf: Mutex::new(HashMap::new()),
    })
}

impl Kmem {
    /// The tables for the current scan, read again if a new one started. If
    /// kallsyms can't be read again, the last copy is kept.
    fn tables(&self) -> MutexGuard<'_, Tables> {
        let mut t = self.tables.lock().unwrap_or_else(|e| e.into_inner());
        t.refresh(huginn_core::scan::scan_number(), Ksyms::load);
        t
    }

    /// `/proc/kallsyms`, as read for the current scan.
    pub fn syms(&self) -> Arc<Ksyms> {
        self.tables().syms.clone()
    }

    /// Both module walks, done once per scan and shared by the module
    /// collectors and by code-pointer resolution.
    pub fn modules(&self) -> Arc<modules::ModuleWalk> {
        if let Some(m) = self.tables().modules.clone() {
            return m;
        }
        // Not under the lock: the walk looks up globals through syms()
        let walk = Arc::new(modules::walk(self));
        self.tables().modules.get_or_insert(walk).clone()
    }

    /// Every entry on the kernel's `bpf_kallsyms` list: JIT images of BPF
    /// programs and subprograms, trampolines and dispatchers. `/proc/kallsyms`
    /// prints this same list, except when `net.core.bpf_jit_harden` is set or
    /// `bpf_jit_kallsyms` is 0 (RHEL and AlmaLinux default to hardening on),
    /// when it prints none of it. Read from memory, it names the code anyway.
    /// Walked once per scan, and only when kallsyms left an address unnamed.
    pub fn bpf_ksyms(&self) -> Arc<Vec<BpfKsym>> {
        if let Some(k) = self.tables().bpf_ksyms.clone() {
            return k;
        }
        // Not under the lock: the walk looks up its global through syms()
        let walk = Arc::new(settled(|| self.walk_bpf_ksyms()).unwrap_or_default());
        self.tables().bpf_ksyms.get_or_insert(walk).clone()
    }

    /// The `bpf_kallsyms` entry covering `addr`. An address the scan's walk
    /// doesn't cover may be a trampoline rebuilt since (a program attached
    /// to its function), so the list is walked again, once per scan.
    pub fn bpf_ksym_at(&self, addr: u64) -> Option<BpfKsym> {
        let find = |l: &[BpfKsym]| l.iter().find(|k| addr >= k.start && addr < k.end).cloned();
        if let Some(k) = find(&self.bpf_ksyms()) {
            return Some(k);
        }
        if std::mem::replace(&mut self.tables().bpf_ksyms_rewalked, true) {
            return None;
        }
        let walk = Arc::new(settled(|| self.walk_bpf_ksyms()).unwrap_or_default());
        let hit = find(&walk);
        self.tables().bpf_ksyms = Some(walk);
        hit
    }

    fn walk_bpf_ksyms(&self) -> Result<Vec<BpfKsym>, String> {
        const MAX_BPF_KSYMS: usize = 65536;
        const NAME_MAX: usize = 128;
        let b = &self.btf;
        let e = |e: btf::BtfError| e.to_string();
        let start = b.offset_of("bpf_ksym", "start").map_err(e)?;
        let end = b.offset_of("bpf_ksym", "end").map_err(e)?;
        let name = b.offset_of("bpf_ksym", "name").map_err(e)?;
        let lnode = b.offset_of("bpf_ksym", "lnode").map_err(e)?;
        let head = self.global("bpf_kallsyms")?;
        let mut out = Vec::new();
        for node in list_nodes(&self.kcore, head, MAX_BPF_KSYMS)? {
            let ksym = node - lnode;
            let (Ok(lo), Ok(hi)) = (self.kcore.u64(ksym + start), self.kcore.u64(ksym + end))
            else {
                continue;
            };
            if hi <= lo {
                continue;
            }
            let name = self
                .kcore
                .cstr_array(ksym + name, NAME_MAX)
                .unwrap_or_default();
            out.push(BpfKsym {
                start: lo,
                end: hi,
                name,
            });
        }
        Ok(out)
    }

    /// Types for structs a module defines, e.g. nf_tables' `nft_chain`: vmlinux if
    /// the module is built in, else the module's split BTF, parsed once.
    pub fn btf_for(&'static self, module: &str, wanted: &str) -> Result<&'static Btf, String> {
        if self.btf.has_struct(wanted) {
            return Ok(&self.btf);
        }
        let mut cache = self.module_btf.lock().unwrap_or_else(|e| e.into_inner());
        cache
            .entry(module.to_string())
            .or_insert_with(|| {
                let path = format!("/sys/kernel/btf/{module}");
                let data = fs::read(&path).map_err(|e| format!("{path}: {e}"))?;
                let btf = Btf::parse_split(&data, &self.btf).map_err(|e| format!("{path}: {e}"))?;
                Ok(&*Box::leak(Box::new(btf)))
            })
            .clone()
    }

    /// A global the walker needs, by name. Must exist exactly once in the core kernel.
    pub fn global(&self, name: &str) -> Result<u64, String> {
        match self.syms().core_addrs(name).as_slice() {
            [a] => Ok(*a),
            [] => Err(format!("kallsyms has no {name} (CONFIG_KALLSYMS_ALL off?)")),
            _ => Err(format!("kallsyms has several symbols named {name}")),
        }
    }

    /// Every network namespace on `net_namespace_list`, and the parts that
    /// could not be read.
    pub fn net_namespaces(&self) -> Result<(Vec<NetNs>, Vec<String>), String> {
        const MAX_NETNS: usize = 65536;
        let b = &self.btf;
        let e = |e: btf::BtfError| e.to_string();
        let list = b.offset_of("net", "list").map_err(e)?;
        let inum = b.offset_of("net", "ns.inum").map_err(e)?;
        let head = self.global("net_namespace_list")?;
        let nodes = list_nodes(&self.kcore, head, MAX_NETNS)?;
        // The rule nfnetlink_hooks uses for the host, so host keys agree.
        let host = match fs::metadata("/proc/1/ns/net") {
            Ok(m) => Some(m.ino()),
            Err(_) => self
                .global("init_net")
                .ok()
                .and_then(|a| self.kcore.u32(a + inum).ok())
                .map(u64::from),
        };
        let mut out = Vec::new();
        let mut gaps = Vec::new();
        for node in nodes {
            let addr = node - list;
            match self.kcore.u32(addr + inum) {
                Ok(i) => out.push(NetNs {
                    addr,
                    inum: i as u64,
                    host: Some(i as u64) == host,
                }),
                Err(err) => gaps.push(format!("struct net {addr:#x}: {err}")),
            }
        }
        Ok((out, gaps))
    }

    /// `bpf_prog->aux->id`.
    pub fn bpf_prog_id(&self, prog: u64) -> Result<u32, String> {
        let b = &self.btf;
        let e = |e: btf::BtfError| e.to_string();
        let aux = self
            .kcore
            .u64(prog + b.offset_of("bpf_prog", "aux").map_err(e)?)
            .map_err(|e| format!("bpf_prog {prog:#x}: {e}"))?;
        self.kcore
            .u32(aux + b.offset_of("bpf_prog_aux", "id").map_err(e)?)
            .map_err(|e| format!("bpf_prog_aux {aux:#x}: {e}"))
    }

    /// Name a code address and say what backs it: a kallsyms symbol, a module
    /// on the `modules` list, a module found only by walking memory, or nothing.
    pub fn resolve_code(&self, addr: u64) -> CodeRef {
        let syms = self.syms();
        let within = |lo: u64, hi: u64| addr >= lo && addr < hi;
        let core = |a: &str, b: &str| match (syms.core_addr(a), syms.core_addr(b)) {
            (Some(lo), Some(hi)) => within(lo, hi),
            _ => false,
        };
        if (core("_stext", "_etext") || core("_sinittext", "_einittext"))
            && let Some(s) = syms.nearest_in(addr, None)
        {
            return CodeRef::named(addr, s.name.clone(), s.addr, None, Backing::Kallsyms);
        }

        if let Some((m, base, listed)) = self.modules().module_at(addr) {
            let owner = m.name.clone();
            // Only a symbol of the owning module, inside the same region, names it.
            if let Some(s) = syms
                .nearest_in(addr, Some(&owner))
                .filter(|s| s.addr >= base)
            {
                return CodeRef::named(
                    addr,
                    s.name.clone(),
                    s.addr,
                    Some(owner),
                    Backing::Kallsyms,
                );
            }
            // The module's memory exists but kallsyms doesn't name the code.
            // On the `modules` list, its symbol table was stripped (WSL2 ships
            // its modules that way). Off it, the module unlinked itself, and
            // kallsyms walks that same list. Its own symbol table may still
            // name the code.
            let backing = if listed {
                Backing::ModuleList
            } else {
                Backing::ModuleMemoryOnly
            };
            return match modules::module_symbol(self, m, addr).filter(|(_, a)| *a >= base) {
                Some((name, at)) => CodeRef::named(addr, name, at, Some(owner), backing),
                None => CodeRef {
                    addr,
                    symbol: None,
                    module: Some(owner),
                    backing,
                },
            };
        }

        // JIT images and trampolines have kallsyms entries under pseudo-modules.
        const GENERATED: &[&str] = &["bpf", "__builtin__ftrace", "__builtin__kprobes"];
        if let Some(s) = syms.nearest(addr)
            && let Some(m) = &s.module
            && GENERATED.contains(&m.as_str())
            && addr - s.addr < 0x2000
        {
            return CodeRef::named(
                addr,
                s.name.clone(),
                s.addr,
                Some(m.clone()),
                Backing::Kallsyms,
            );
        }

        // Hidden from kallsyms by BPF JIT hardening, but on the kernel's own
        // list. Both lists are the same `bpf_kallsyms`, so this is as good a
        // name as kallsyms would have given.
        if let Some(k) = self.bpf_ksym_at(addr) {
            return CodeRef::named(
                addr,
                k.name.clone(),
                k.start,
                Some("bpf".into()),
                Backing::BpfKsyms,
            );
        }

        CodeRef {
            addr,
            symbol: None,
            module: None,
            backing: Backing::None,
        }
    }
}

/// One entry of the kernel's `bpf_kallsyms` list (`struct bpf_ksym`)
#[derive(Debug, Clone, PartialEq)]
pub struct BpfKsym {
    pub start: u64,
    pub end: u64,
    /// `bpf_prog_<tag>_<name>`, `bpf_trampoline_<key>`, `bpf_dispatcher_<name>`
    pub name: String,
}

pub struct NetNs {
    /// `struct net *`.
    pub addr: u64,
    pub inum: u64,
    /// The namespace of PID 1.
    pub host: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Backing {
    /// kallsyms names it.
    Kallsyms,
    /// Inside the memory of a module linked on the `modules` list, but
    /// /proc/kallsyms has no symbol for it: the module's symbol table is
    /// stripped.
    ModuleList,
    /// Inside a module found by walking memory that is not on the `modules`
    /// list, so /proc/kallsyms has no symbol for it (the symbol, if any, comes
    /// from the module's own table).
    ModuleMemoryOnly,
    /// JIT code on the kernel's `bpf_kallsyms` list that /proc/kallsyms
    /// doesn't print, because BPF JIT hardening hides it
    BpfKsyms,
    /// Not core text, not any module, not generated code.
    None,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CodeRef {
    pub addr: u64,
    /// `sym+0xoff`.
    pub symbol: Option<String>,
    pub module: Option<String>,
    pub backing: Backing,
}

impl CodeRef {
    fn named(addr: u64, name: String, base: u64, module: Option<String>, b: Backing) -> CodeRef {
        let symbol = if addr == base {
            name
        } else {
            format!("{name}+{:#x}", addr - base)
        };
        CodeRef {
            addr,
            symbol: Some(symbol),
            module,
            backing: b,
        }
    }

    /// The bare function name, for keys.
    pub fn function(&self) -> Option<&str> {
        self.symbol
            .as_deref()
            .map(|s| s.split('+').next().unwrap_or(s))
    }

    /// `sym+0x4 [mod]`, `<unnamed> [mod]` or `0xffff...`.
    pub fn display(&self) -> String {
        match (&self.symbol, &self.module) {
            (Some(s), Some(m)) => format!("{s} [{m}]"),
            (Some(s), None) => s.clone(),
            (None, Some(m)) => format!("{:#x} [{m}]", self.addr),
            (None, None) => format!("{:#x}", self.addr),
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "addr": format!("{:#x}", self.addr),
            "symbol": self.symbol,
            "module": self.module,
            "backing": match self.backing {
                Backing::Kallsyms => "kallsyms",
                Backing::ModuleList => "module_list",
                Backing::ModuleMemoryOnly => "module_memory_only",
                Backing::BpfKsyms => "bpf_ksyms",
                Backing::None => "none",
            },
        })
    }
}

/// Walks of a list the kernel changes as it runs (`bpf_kallsyms` gains and
/// loses an entry with every BPF program loaded or freed) fail when a node
/// changes under the read. Try again a few times before giving up.
fn settled<T>(mut walk: impl FnMut() -> Result<T, String>) -> Result<T, String> {
    const TRIES: usize = 5;
    let mut last = walk();
    for _ in 1..TRIES {
        if last.is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
        last = walk();
    }
    last
}

/// Bounded walk of a kernel `list_head`, yielding each node address (not the
/// containing struct). Stops with an error on a broken back link or a cycle.
pub fn list_nodes(kcore: &Kcore, head: u64, limit: usize) -> Result<Vec<u64>, String> {
    let mut nodes = Vec::new();
    let mut prev = head;
    let mut cur = kcore
        .u64(head)
        .map_err(|e| format!("list head {head:#x}: {e}"))?;
    while cur != head {
        if nodes.len() >= limit {
            return Err(format!("list at {head:#x} longer than {limit}, stopped"));
        }
        let back = kcore
            .u64(cur + 8)
            .map_err(|e| format!("list node {cur:#x}: {e}"))?;
        if back != prev {
            return Err(format!(
                "list node {cur:#x} has prev {back:#x}, expected {prev:#x} (changed during read?)"
            ));
        }
        nodes.push(cur);
        prev = cur;
        cur = kcore
            .u64(cur)
            .map_err(|e| format!("list node {cur:#x}: {e}"))?;
    }
    Ok(nodes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const AT_START: &str = "ffffffffc01c2400 t bpf_trampoline_6442513953\t[bpf]\n";
    // The same function's trampoline, rebuilt elsewhere after another
    // program attached to it
    const REBUILT: &str = "ffffffffc020f580 t bpf_trampoline_6442513953\t[bpf]\n";

    fn tables() -> Tables {
        Tables {
            scan: 1,
            syms: Arc::new(Ksyms::parse(AT_START)),
            modules: Some(Arc::new(modules::ModuleWalk {
                list: None,
                tree: None,
            })),
            bpf_ksyms: Some(Arc::new(Vec::new())),
            bpf_ksyms_rewalked: true,
        }
    }

    #[test]
    fn a_list_walk_that_raced_a_change_is_tried_again() {
        let mut n = 0;
        let r = settled(|| {
            n += 1;
            if n < 3 {
                Err("changed during read?".to_string())
            } else {
                Ok(n)
            }
        });
        assert_eq!(r, Ok(3));

        let mut n = 0;
        let r: Result<(), String> = settled(|| {
            n += 1;
            Err("no bpf_ksym in BTF".into())
        });
        assert!(r.is_err());
        assert_eq!(n, 5, "gives up after a few tries");
    }

    fn names(t: &Tables, addr: u64) -> Option<String> {
        t.syms
            .nearest(addr)
            .filter(|s| s.addr == addr)
            .map(|s| s.name.clone())
    }

    #[test]
    fn a_later_scan_reads_kallsyms_and_the_module_lists_again() {
        let mut t = tables();
        t.refresh(1, || panic!("read again within the same scan"));
        assert!(t.modules.is_some());

        t.refresh(2, || Ok(Ksyms::parse(REBUILT)));
        assert_eq!(
            names(&t, 0xffffffffc020f580).as_deref(),
            Some("bpf_trampoline_6442513953")
        );
        assert_eq!(names(&t, 0xffffffffc01c2400), None);
        assert!(t.modules.is_none(), "module walk kept from an earlier scan");
        assert!(t.bpf_ksyms.is_none() && !t.bpf_ksyms_rewalked);
        assert_eq!(t.scan, 2);
    }

    #[test]
    fn kallsyms_that_cant_be_read_again_keeps_the_last_copy() {
        let mut t = tables();
        t.refresh(2, || Err(std::io::Error::other("gone")));
        assert_eq!(
            names(&t, 0xffffffffc01c2400).as_deref(),
            Some("bpf_trampoline_6442513953")
        );
        assert!(t.modules.is_none());
    }
}
