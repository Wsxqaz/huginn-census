//! Full `/proc/kallsyms` table: symbol → address for locating kernel globals,
//! and address → nearest text symbol for naming function pointers.

use std::collections::HashMap;
use std::fs;
use std::io;

#[derive(Debug, Clone, PartialEq)]
pub struct Sym {
    pub name: String,
    pub addr: u64,
    /// `None` for the core kernel; `bpf`, `__builtin__ftrace` etc. for generated code.
    pub module: Option<String>,
}

pub struct Ksyms {
    /// Every symbol by name; static symbols can repeat across files.
    by_name: HashMap<String, Vec<(u64, Option<String>)>>,
    /// Text symbols sorted by address.
    text: Vec<Sym>,
    /// Text symbols per module (`None` = core kernel), each sorted by address.
    /// Lookups go through the owning module because kallsyms keeps stale entries
    /// for modules' freed `__init` code, at addresses since reused by others.
    by_module: HashMap<Option<String>, Vec<Sym>>,
}

impl Ksyms {
    pub fn load() -> io::Result<Ksyms> {
        let ksyms = Ksyms::parse(&fs::read_to_string("/proc/kallsyms")?);
        if ksyms.text.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "/proc/kallsyms shows no addresses (needs root and kptr_restrict < 2)",
            ));
        }
        Ok(ksyms)
    }

    pub fn parse(text: &str) -> Ksyms {
        let mut by_name: HashMap<String, Vec<(u64, Option<String>)>> = HashMap::new();
        let mut syms = Vec::new();
        for line in text.lines() {
            let mut f = line.split_whitespace();
            let (Some(addr), Some(ty), Some(name)) = (f.next(), f.next(), f.next()) else {
                continue;
            };
            let Ok(addr) = u64::from_str_radix(addr, 16) else {
                continue;
            };
            if addr == 0 {
                continue;
            }
            let module = f
                .next()
                .map(|m| m.trim_matches(|c| c == '[' || c == ']').to_string());
            by_name
                .entry(name.to_string())
                .or_default()
                .push((addr, module.clone()));
            if matches!(ty, "t" | "T" | "w" | "W") {
                syms.push(Sym {
                    name: name.to_string(),
                    addr,
                    module,
                });
            }
        }
        syms.sort_by_key(|s| s.addr);
        let mut by_module: HashMap<Option<String>, Vec<Sym>> = HashMap::new();
        for s in &syms {
            by_module
                .entry(s.module.clone())
                .or_default()
                .push(s.clone());
        }
        Ksyms {
            by_name,
            text: syms,
            by_module,
        }
    }

    /// Addresses of a core-kernel symbol (not from a module or generated code).
    pub fn core_addrs(&self, name: &str) -> Vec<u64> {
        self.by_name
            .get(name)
            .map(|v| {
                v.iter()
                    .filter(|(_, m)| m.is_none())
                    .map(|(a, _)| *a)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The unique core-kernel address of `name`.
    pub fn core_addr(&self, name: &str) -> Option<u64> {
        match self.core_addrs(name).as_slice() {
            [a] => Some(*a),
            _ => None,
        }
    }

    /// The text symbol at or below `addr`, from any module.
    pub fn nearest(&self, addr: u64) -> Option<&Sym> {
        let i = self.text.partition_point(|s| s.addr <= addr);
        i.checked_sub(1).map(|i| &self.text[i])
    }

    /// The text symbol at or below `addr` within one module (`None` = core kernel).
    pub fn nearest_in(&self, addr: u64, module: Option<&str>) -> Option<&Sym> {
        let syms = self.by_module.get(&module.map(str::to_string))?;
        let i = syms.partition_point(|s| s.addr <= addr);
        i.checked_sub(1).map(|i| &syms[i])
    }

    /// Core-kernel text symbols, sorted by address.
    pub fn core_text(&self) -> &[Sym] {
        self.by_module.get(&None).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Text symbols of one module, as (lowest, highest) address, for sanity bounds.
    pub fn module_span(&self, module: &str) -> Option<(u64, u64)> {
        let mut it = self
            .text
            .iter()
            .filter(|s| s.module.as_deref() == Some(module))
            .map(|s| s.addr);
        let first = it.next()?;
        Some(it.fold((first, first), |(lo, hi), a| (lo.min(a), hi.max(a))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
ffffffff81000000 T _stext
ffffffff81001000 T do_unlinkat
ffffffff81002000 t helper
ffffffff82000000 D modules
ffffffff82000100 d mod_tree
ffffffff82000200 d dup
ffffffff82000300 d dup
ffffffffc0001000 t thunk\t[hgn_hide]
ffffffffc0002000 t bpf_prog_0123456789abcdef_x\t[bpf]
0000000000000000 T hidden_without_root
";

    #[test]
    fn looks_up_core_globals() {
        let k = Ksyms::parse(SAMPLE);
        assert_eq!(k.core_addr("modules"), Some(0xffffffff82000000));
        assert_eq!(k.core_addr("dup"), None, "ambiguous");
        assert_eq!(k.core_addrs("dup").len(), 2);
        assert_eq!(k.core_addr("thunk"), None, "module symbol");
        assert_eq!(k.core_addr("hidden_without_root"), None);
    }

    #[test]
    fn nearest_text_symbol() {
        let k = Ksyms::parse(SAMPLE);
        assert_eq!(k.nearest(0xffffffff81001004).unwrap().name, "do_unlinkat");
        let s = k.nearest(0xffffffffc0001010).unwrap();
        assert_eq!(s.name, "thunk");
        assert_eq!(s.module.as_deref(), Some("hgn_hide"));
        assert!(k.nearest(0x1000).is_none());
        // Data symbols are not text.
        assert_eq!(k.nearest(0xffffffff82000100).unwrap().name, "helper");
    }

    #[test]
    fn stale_init_symbols_of_other_modules_are_ignored() {
        let k = Ksyms::parse(
            "ffffffffc0631010 t hgn_callback\t[hgn_hook]\n\
             ffffffffc0631010 T zram_init\t[zram]\n",
        );
        assert_eq!(
            k.nearest_in(0xffffffffc0631010, Some("hgn_hook"))
                .unwrap()
                .name,
            "hgn_callback"
        );
        assert_eq!(k.nearest_in(0xffffffffc0631010, None), None);
        assert_eq!(k.nearest_in(0xffffffffc0631010, Some("nope")), None);
    }

    #[test]
    fn module_span() {
        let k = Ksyms::parse(SAMPLE);
        assert_eq!(
            k.module_span("hgn_hide"),
            Some((0xffffffffc0001000, 0xffffffffc0001000))
        );
        assert_eq!(k.module_span("nope"), None);
    }
}
