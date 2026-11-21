//! Loaded modules, found two ways in kernel memory:
//!
//! - the `modules` list (`struct module.list`), the list `/proc/modules`,
//!   kallsyms and `lsmod` all read. Reading it directly bypasses a hooked
//!   `/proc/modules` show function.
//! - `mod_tree`, the latched rb-tree the kernel uses to map an address to its
//!   module (`__module_address`). A module that unlinks itself from `modules`
//!   to hide has to stay in this tree, or the kernel can't attribute its code.
//!
//! Both walks also record each module's memory ranges, which resolve code
//! pointers to modules that kallsyms no longer lists.

use std::collections::HashSet;

use huginn_core::{CollectError, Collector, HookClass, KernelRef, Observed, SourceGroup};
use serde_json::json;

use super::Kmem;

const MAX_MODULES: usize = 16384;

#[derive(Debug, Clone)]
pub struct KModule {
    pub addr: u64,
    pub name: String,
    pub state: String,
    pub taints: u64,
    /// (base, size) of each memory region (text, data, init, ...).
    pub ranges: Vec<(u64, u64)>,
    /// `struct mod_kallsyms *`: the module's own symbol table, 0 if none.
    pub kallsyms: u64,
    /// The module's tracepoints: (`tracepoints_ptrs`, `num_tracepoints`).
    pub tracepoints: (u64, u32),
}

#[derive(Default)]
pub struct ModuleWalk {
    pub list: Option<WalkResult>,
    pub tree: Option<WalkResult>,
}

pub type WalkResult = Result<Vec<KModule>, String>;

impl ModuleWalk {
    /// The module whose memory contains `addr`, from either walk, with the base
    /// of the region it falls in.
    pub fn module_at(&self, addr: u64) -> Option<(&KModule, u64)> {
        [&self.list, &self.tree]
            .into_iter()
            .flatten()
            .flatten()
            .flatten()
            .find_map(|m| {
                m.ranges
                    .iter()
                    .find(|&&(b, s)| addr >= b && addr < b + s)
                    .map(|&(b, _)| (m, b))
            })
    }
}

const ELF64_SYM_SIZE: u64 = 24;
const STT_FUNC: u8 = 2;
const MAX_MODULE_SYMS: u64 = 1 << 17;

/// Name `addr` from the module's own symbol table (`mod->kallsyms`), which the
/// kernel's `%ps` uses too. /proc/kallsyms reaches it only through the `modules`
/// list, so this still names code of a module that unlinked itself.
/// Returns the function symbol containing `addr`, or the nearest one below it.
pub fn module_symbol(k: &Kmem, m: &KModule, addr: u64) -> Option<(String, u64)> {
    if m.kallsyms == 0 {
        return None;
    }
    let b = &k.btf;
    let symtab = k
        .kcore
        .u64(m.kallsyms + b.offset_of("mod_kallsyms", "symtab").ok()?)
        .ok()?;
    let num = k
        .kcore
        .u32(m.kallsyms + b.offset_of("mod_kallsyms", "num_symtab").ok()?)
        .ok()? as u64;
    let strtab = k
        .kcore
        .u64(m.kallsyms + b.offset_of("mod_kallsyms", "strtab").ok()?)
        .ok()?;
    if symtab == 0 || strtab == 0 || num > MAX_MODULE_SYMS {
        return None;
    }
    let mut raw = vec![0u8; (num * ELF64_SYM_SIZE) as usize];
    k.kcore.read(symtab, &mut raw).ok()?;
    let best = elf_nearest_func(&raw, addr)?;
    let name = k.kcore.cstr_ptr(strtab + best.0 as u64, 256).ok()?;
    (!name.is_empty()).then_some((name, best.1))
}

/// (st_name, st_value) of the function symbol in an Elf64_Sym table that
/// contains `addr`, else the closest one at or below it.
fn elf_nearest_func(table: &[u8], addr: u64) -> Option<(u32, u64)> {
    let mut best: Option<(u32, u64)> = None;
    for sym in table.chunks_exact(ELF64_SYM_SIZE as usize) {
        let st_name = u32::from_le_bytes(sym[0..4].try_into().unwrap());
        let st_info = sym[4];
        let value = u64::from_le_bytes(sym[8..16].try_into().unwrap());
        let size = u64::from_le_bytes(sym[16..24].try_into().unwrap());
        if st_info & 0xf != STT_FUNC || st_name == 0 || value > addr {
            continue;
        }
        if addr < value + size {
            return Some((st_name, value));
        }
        if best.is_none_or(|(_, v)| value > v) {
            best = Some((st_name, value));
        }
    }
    best
}

/// Struct offsets for reading one `struct module`.
struct Layout {
    list: u64,
    name: u64,
    name_len: usize,
    state: u64,
    taints: Option<u64>,
    kallsyms: Option<u64>,
    tracepoints: Option<(u64, u64)>,
    /// Offsets of (base, size) pairs; size is an `unsigned int`.
    ranges: Vec<(u64, u64)>,
    unformed: Option<i64>,
    states: Vec<(i64, &'static str)>,
}

fn layout(k: &Kmem) -> Result<Layout, String> {
    let b = &k.btf;
    let e = |e: super::btf::BtfError| e.to_string();
    let mut ranges = Vec::new();
    if b.has_member("module", "mem") {
        // 6.4+: struct module_memory mem[MOD_MEM_NUM_TYPES]
        let n = b.array_len("module", "mem").map_err(e)?;
        for i in 0..n {
            ranges.push((
                b.offset_of("module", &format!("mem[{i}].base"))
                    .map_err(e)?,
                b.offset_of("module", &format!("mem[{i}].size"))
                    .map_err(e)?,
            ));
        }
    } else {
        // Older kernels: struct module_layout core_layout, init_layout.
        for l in ["core_layout", "init_layout"] {
            ranges.push((
                b.offset_of("module", &format!("{l}.base")).map_err(e)?,
                b.offset_of("module", &format!("{l}.size")).map_err(e)?,
            ));
        }
    }
    let states = [
        ("MODULE_STATE_LIVE", "Live"),
        ("MODULE_STATE_COMING", "Loading"),
        ("MODULE_STATE_GOING", "Unloading"),
        ("MODULE_STATE_UNFORMED", "Unformed"),
    ]
    .into_iter()
    .filter_map(|(n, s)| b.enum_value(n).map(|v| (v, s)))
    .collect();
    Ok(Layout {
        list: b.offset_of("module", "list").map_err(e)?,
        name: b.offset_of("module", "name").map_err(e)?,
        name_len: b.array_len("module", "name").map_err(e)? as usize,
        state: b.offset_of("module", "state").map_err(e)?,
        taints: b.offset_of("module", "taints").ok(),
        kallsyms: b.offset_of("module", "kallsyms").ok(),
        tracepoints: b
            .offset_of("module", "tracepoints_ptrs")
            .ok()
            .zip(b.offset_of("module", "num_tracepoints").ok()),
        ranges,
        unformed: b.enum_value("MODULE_STATE_UNFORMED"),
        states,
    })
}

/// Read one `struct module`. `None` for a module still being set up, which
/// `/proc/modules` doesn't show either.
fn read_module(k: &Kmem, l: &Layout, addr: u64) -> Result<Option<KModule>, String> {
    let err = |e: std::io::Error| format!("struct module at {addr:#x}: {e}");
    let state = k.kcore.u32(addr + l.state).map_err(err)? as i32 as i64;
    if Some(state) == l.unformed {
        return Ok(None);
    }
    let name = k.kcore.cstr_array(addr + l.name, l.name_len).map_err(err)?;
    if name.is_empty() || !name.bytes().all(|c| c.is_ascii_graphic()) {
        return Err(format!("struct module at {addr:#x} has an unreadable name"));
    }
    let taints = match l.taints {
        Some(off) => k.kcore.u64(addr + off).map_err(err)?,
        None => 0,
    };
    let kallsyms = match l.kallsyms {
        Some(off) => k.kcore.u64(addr + off).map_err(err)?,
        None => 0,
    };
    let tracepoints = match l.tracepoints {
        Some((ptrs, num)) => (
            k.kcore.u64(addr + ptrs).map_err(err)?,
            k.kcore.u32(addr + num).map_err(err)?,
        ),
        None => (0, 0),
    };
    let mut ranges = Vec::new();
    for &(base_off, size_off) in &l.ranges {
        let base = k.kcore.u64(addr + base_off).map_err(err)?;
        let size = k.kcore.u32(addr + size_off).map_err(err)? as u64;
        if base != 0 && size != 0 {
            ranges.push((base, size));
        }
    }
    let state = l
        .states
        .iter()
        .find(|(v, _)| *v == state)
        .map(|(_, s)| s.to_string())
        .unwrap_or_else(|| state.to_string());
    Ok(Some(KModule {
        addr,
        name,
        state,
        taints,
        ranges,
        kallsyms,
        tracepoints,
    }))
}

pub fn walk(k: &Kmem) -> ModuleWalk {
    let l = match layout(k) {
        Ok(l) => l,
        Err(e) => {
            return ModuleWalk {
                list: Some(Err(e.clone())),
                tree: Some(Err(e)),
            };
        }
    };
    ModuleWalk {
        list: Some(walk_list(k, &l)),
        tree: Some(walk_tree(k, &l)),
    }
}

fn walk_list(k: &Kmem, l: &Layout) -> Result<Vec<KModule>, String> {
    let head = k.global("modules")?;
    let nodes = super::list_nodes(&k.kcore, head, MAX_MODULES)?;
    let mut out = Vec::new();
    for node in nodes {
        if let Some(m) = read_module(k, l, node - l.list)? {
            out.push(m);
        }
    }
    Ok(out)
}

fn walk_tree(k: &Kmem, l: &Layout) -> Result<Vec<KModule>, String> {
    let b = &k.btf;
    let e = |e: super::btf::BtfError| e.to_string();
    let root = k.global("mod_tree")?
        + b.offset_of("mod_tree_root", "root.tree[0]").map_err(|_| {
            "mod_tree has no latch tree (CONFIG_MODULES_TREE_LOOKUP off)".to_string()
        })?
        + b.offset_of("rb_root", "rb_node").map_err(e)?;
    let left = b.offset_of("rb_node", "rb_left").map_err(e)?;
    let right = b.offset_of("rb_node", "rb_right").map_err(e)?;
    // rb_node → its latch_tree_node.node[0] → the enclosing mod_tree_node.
    let to_mtn = b.offset_of("mod_tree_node", "node").map_err(e)?
        + b.offset_of("latch_tree_node", "node[0]").map_err(e)?;
    let mtn_mod = b.offset_of("mod_tree_node", "mod").map_err(e)?;

    let mut stack = vec![
        k.kcore
            .u64(root)
            .map_err(|e| format!("mod_tree root: {e}"))?,
    ];
    let mut seen_nodes = HashSet::new();
    let mut seen_mods = HashSet::new();
    let mut out = Vec::new();
    while let Some(node) = stack.pop() {
        if node == 0 {
            continue;
        }
        if !seen_nodes.insert(node) || seen_nodes.len() > MAX_MODULES * 8 {
            return Err(format!("mod_tree loops or is too large at {node:#x}"));
        }
        let err = |e: std::io::Error| format!("mod_tree node {node:#x}: {e}");
        stack.push(k.kcore.u64(node + left).map_err(err)?);
        stack.push(k.kcore.u64(node + right).map_err(err)?);
        // One tree node per memory region; report each module once.
        let module = k.kcore.u64(node - to_mtn + mtn_mod).map_err(err)?;
        if seen_mods.insert(module)
            && let Some(m) = read_module(k, l, module)?
        {
            out.push(m);
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Taint letters as the kernel prints them (kernel/panic.c `taint_flags`).
fn taint_letters(taints: u64) -> String {
    const LETTERS: &[u8] = b"PFSRMBUDAWCIOELKXTN";
    LETTERS
        .iter()
        .enumerate()
        .filter(|(i, _)| taints & (1 << i) != 0)
        .map(|(_, &c)| c as char)
        .collect()
}

fn observed(m: &KModule) -> Observed {
    let taints = taint_letters(m.taints);
    Observed {
        class: HookClass::KernelModule,
        kernel_ref: KernelRef::Module(m.name.clone()),
        attach_point: None,
        raw: json!({
            "struct_addr": format!("{:#x}", m.addr),
            "state": m.state,
            "ranges": m.ranges.iter().map(|(b, s)| json!({"base": format!("{b:#x}"), "size": s})).collect::<Vec<_>>(),
            "taints": taints,
            "out_of_tree": taints.contains('O'),
            "unsigned": taints.contains('E'),
            "proprietary": taints.contains('P'),
            "livepatch": taints.contains('K'),
        }),
    }
}

fn collect(which: fn(&ModuleWalk) -> &Option<WalkResult>) -> Result<Vec<Observed>, CollectError> {
    let k = super::get()?;
    let walks = k.modules();
    match which(&walks) {
        Some(Ok(mods)) => Ok(mods.iter().map(observed).collect()),
        Some(Err(e)) => Err(CollectError::Skipped(e.clone())),
        None => Err(CollectError::Skipped("not walked".into())),
    }
}

/// The `modules` list, read from memory.
pub struct KmemModuleList;

impl Collector for KmemModuleList {
    fn name(&self) -> &'static str {
        "kmem_module_list"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::Other
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        collect(|w| &w.list)
    }
}

/// `mod_tree`, read from memory.
pub struct KmemModTree;

impl Collector for KmemModTree {
    fn name(&self) -> &'static str {
        "kmem_mod_tree"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::Other
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        collect(|w| &w.tree)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn taint_letters_match_kernel_order() {
        assert_eq!(taint_letters(0), "");
        assert_eq!(taint_letters((1 << 12) | (1 << 13)), "OE");
        assert_eq!(taint_letters(1 | (1 << 15)), "PK");
    }

    #[test]
    fn module_at_uses_either_walk() {
        let m = |name: &str, base: u64| KModule {
            addr: 0,
            name: name.into(),
            state: "Live".into(),
            taints: 0,
            ranges: vec![(base, 0x1000)],
            kallsyms: 0,
            tracepoints: (0, 0),
        };
        let w = ModuleWalk {
            list: Some(Ok(vec![m("listed", 0xffffffffc0000000)])),
            tree: Some(Ok(vec![m("hidden", 0xffffffffc0100000)])),
        };
        let at = |a| w.module_at(a).map(|(m, b)| (m.name.clone(), b));
        assert_eq!(
            at(0xffffffffc0000010),
            Some(("listed".into(), 0xffffffffc0000000))
        );
        assert_eq!(
            at(0xffffffffc0100fff),
            Some(("hidden".into(), 0xffffffffc0100000))
        );
        assert_eq!(at(0xffffffffc0101000), None);
    }

    #[test]
    fn nearest_function_in_elf_symtab() {
        let sym = |name: u32, info: u8, value: u64, size: u64| {
            let mut v = name.to_le_bytes().to_vec();
            v.extend([info, 0, 0, 0]);
            v.extend(value.to_le_bytes());
            v.extend(size.to_le_bytes());
            v
        };
        let table = [
            sym(0, 0, 0, 0),
            sym(1, STT_FUNC, 0x1000, 0x20),
            sym(9, 1, 0x1030, 8), // object, not a function
            sym(5, STT_FUNC, 0x1040, 0x10),
        ]
        .concat();
        assert_eq!(elf_nearest_func(&table, 0x1010), Some((1, 0x1000)));
        assert_eq!(elf_nearest_func(&table, 0x1044), Some((5, 0x1040)));
        // Past a function's end, the nearest one below still names it.
        assert_eq!(elf_nearest_func(&table, 0x1034), Some((1, 0x1000)));
        assert_eq!(elf_nearest_func(&table, 0xfff), None);
    }
}
