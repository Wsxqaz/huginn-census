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
pub mod text_entry;
pub mod tracepoints;

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::sync::{Mutex, OnceLock};

use huginn_core::CollectError;
use serde_json::{Value, json};

use btf::Btf;
use kcore::Kcore;
use ksyms::Ksyms;

pub struct Kmem {
    pub kcore: Kcore,
    pub btf: Btf,
    pub syms: Ksyms,
    modules: OnceLock<modules::ModuleWalk>,
    module_btf: Mutex<HashMap<String, Result<&'static Btf, String>>>,
}

static KMEM: OnceLock<Result<Kmem, String>> = OnceLock::new();

/// The shared reader, opened once per process. Errors become `Skipped`.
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
        syms,
        modules: OnceLock::new(),
        module_btf: Mutex::new(HashMap::new()),
    })
}

impl Kmem {
    /// Both module walks, done once and shared by the module collectors and by
    /// code-pointer resolution.
    pub fn modules(&self) -> &modules::ModuleWalk {
        self.modules.get_or_init(|| modules::walk(self))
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
        match self.syms.core_addrs(name).as_slice() {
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
    /// found only by walking memory, or nothing.
    pub fn resolve_code(&self, addr: u64) -> CodeRef {
        let within = |lo: u64, hi: u64| addr >= lo && addr < hi;
        let core = |a: &str, b: &str| match (self.syms.core_addr(a), self.syms.core_addr(b)) {
            (Some(lo), Some(hi)) => within(lo, hi),
            _ => false,
        };
        if (core("_stext", "_etext") || core("_sinittext", "_einittext"))
            && let Some(s) = self.syms.nearest_in(addr, None)
        {
            return CodeRef::named(addr, s.name.clone(), s.addr, None, Backing::Kallsyms);
        }

        if let Some((m, base)) = self.modules().module_at(addr) {
            let owner = m.name.clone();
            // Only a symbol of the owning module, inside the same region, names it.
            if let Some(s) = self
                .syms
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
            // The module's memory exists but kallsyms doesn't list it: kallsyms
            // walks the same `modules` list a hiding module unlinks itself from.
            // Its own symbol table still names the code.
            return match modules::module_symbol(self, m, addr).filter(|(_, a)| *a >= base) {
                Some((name, at)) => {
                    CodeRef::named(addr, name, at, Some(owner), Backing::ModuleMemoryOnly)
                }
                None => CodeRef {
                    addr,
                    symbol: None,
                    module: Some(owner),
                    backing: Backing::ModuleMemoryOnly,
                },
            };
        }

        // JIT images and trampolines have kallsyms entries under pseudo-modules.
        const GENERATED: &[&str] = &["bpf", "__builtin__ftrace", "__builtin__kprobes"];
        if let Some(s) = self.syms.nearest(addr)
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

        CodeRef {
            addr,
            symbol: None,
            module: None,
            backing: Backing::None,
        }
    }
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
    /// Inside a module found by walking memory, but /proc/kallsyms has no symbol
    /// for it (the symbol, if any, comes from the module's own table).
    ModuleMemoryOnly,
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
                Backing::ModuleMemoryOnly => "module_memory_only",
                Backing::None => "none",
            },
        })
    }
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
