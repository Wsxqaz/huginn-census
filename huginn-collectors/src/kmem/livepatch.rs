//! Livepatches, from `klp_patches` in kernel memory.
//!
//! `/sys/kernel/livepatch/<name>` is the patch's kobject; a patch can remove that
//! directory and stay registered and applied. The `klp_patches` list is what the
//! livepatch core itself walks, so it holds every registered patch. Each patch
//! also says which functions it replaces and with what code, which sysfs only
//! shows as directory names.
//!
//! Keyed like `sys_livepatch`, by the patch module's name.

use huginn_core::{CollectError, Collector, HookClass, KernelRef, Observed, SourceGroup};
use serde_json::json;

use super::btf::BtfError;
use super::{CodeRef, Kmem};

const MAX_PATCHES: usize = 1024;
const MAX_OBJECTS: usize = 4096;
const MAX_FUNCS: usize = 65536;

struct Layout {
    patch_list: u64,
    patch_mod: u64,
    patch_enabled: u64,
    patch_replace: u64,
    patch_forced: Option<u64>,
    patch_obj_list: u64,
    obj_node: u64,
    obj_name: u64,
    obj_func_list: u64,
    obj_patched: u64,
    func_node: u64,
    func_old_name: u64,
    func_new: u64,
    func_old: u64,
    func_patched: u64,
    func_nop: Option<u64>,
    mod_name: u64,
    mod_name_len: usize,
}

fn layout(k: &Kmem) -> Result<Layout, String> {
    let b = &k.btf;
    let e = |e: BtfError| e.to_string();
    Ok(Layout {
        patch_list: b.offset_of("klp_patch", "list").map_err(e)?,
        patch_mod: b.offset_of("klp_patch", "mod").map_err(e)?,
        patch_enabled: b.offset_of("klp_patch", "enabled").map_err(e)?,
        patch_replace: b.offset_of("klp_patch", "replace").map_err(e)?,
        patch_forced: b.offset_of("klp_patch", "forced").ok(),
        patch_obj_list: b.offset_of("klp_patch", "obj_list").map_err(e)?,
        obj_node: b.offset_of("klp_object", "node").map_err(e)?,
        obj_name: b.offset_of("klp_object", "name").map_err(e)?,
        obj_func_list: b.offset_of("klp_object", "func_list").map_err(e)?,
        obj_patched: b.offset_of("klp_object", "patched").map_err(e)?,
        func_node: b.offset_of("klp_func", "node").map_err(e)?,
        func_old_name: b.offset_of("klp_func", "old_name").map_err(e)?,
        func_new: b.offset_of("klp_func", "new_func").map_err(e)?,
        func_old: b.offset_of("klp_func", "old_func").map_err(e)?,
        func_patched: b.offset_of("klp_func", "patched").map_err(e)?,
        func_nop: b.offset_of("klp_func", "nop").ok(),
        mod_name: b.offset_of("module", "name").map_err(e)?,
        mod_name_len: b.array_len("module", "name").map_err(e)? as usize,
    })
}

#[derive(Debug)]
pub struct Patch {
    pub addr: u64,
    pub name: String,
    pub enabled: bool,
    pub replace: bool,
    pub forced: Option<bool>,
    pub objects: Vec<Object>,
}

#[derive(Debug)]
pub struct Object {
    /// `None`: vmlinux.
    pub name: Option<String>,
    pub patched: bool,
    pub funcs: Vec<Func>,
}

#[derive(Debug)]
pub struct Func {
    pub old_name: String,
    pub old_func: Option<CodeRef>,
    pub new_func: Option<CodeRef>,
    pub patched: bool,
    pub nop: bool,
}

pub fn walk(k: &Kmem) -> Result<(Vec<Patch>, Vec<String>), String> {
    let l = layout(k)?;
    let head = k
        .global("klp_patches")
        .map_err(|e| format!("{e} (CONFIG_LIVEPATCH off?)"))?;
    let mut out = Vec::new();
    let mut gaps = Vec::new();
    for node in super::list_nodes(&k.kcore, head, MAX_PATCHES)? {
        match read_patch(k, &l, node - l.patch_list) {
            Ok(p) => out.push(p),
            Err(e) => gaps.push(e),
        }
    }
    Ok((out, gaps))
}

fn read_patch(k: &Kmem, l: &Layout, p: u64) -> Result<Patch, String> {
    let err = |e: std::io::Error| format!("klp_patch {p:#x}: {e}");
    let byte = |a: u64| k.kcore.read_u8(a).map(|b| b != 0).map_err(err);
    let module = k.kcore.u64(p + l.patch_mod).map_err(err)?;
    let name = k
        .kcore
        .cstr_array(module + l.mod_name, l.mod_name_len)
        .map_err(err)?;
    let mut objects = Vec::new();
    for node in super::list_nodes(&k.kcore, p + l.patch_obj_list, MAX_OBJECTS)? {
        objects.push(read_object(k, l, node - l.obj_node)?);
    }
    Ok(Patch {
        addr: p,
        name,
        enabled: byte(p + l.patch_enabled)?,
        replace: byte(p + l.patch_replace)?,
        forced: l.patch_forced.map(|o| byte(p + o)).transpose()?,
        objects,
    })
}

fn read_object(k: &Kmem, l: &Layout, o: u64) -> Result<Object, String> {
    let err = |e: std::io::Error| format!("klp_object {o:#x}: {e}");
    let name = match k.kcore.u64(o + l.obj_name).map_err(err)? {
        0 => None,
        ptr => Some(k.kcore.cstr_ptr(ptr, 64).map_err(err)?),
    };
    let mut funcs = Vec::new();
    for node in super::list_nodes(&k.kcore, o + l.obj_func_list, MAX_FUNCS)? {
        let f = node - l.func_node;
        let ferr = |e: std::io::Error| format!("klp_func {f:#x}: {e}");
        let code = |off: u64| -> Result<Option<CodeRef>, String> {
            let a = k.kcore.u64(f + off).map_err(ferr)?;
            Ok((a != 0).then(|| k.resolve_code(a)))
        };
        let old_name = k.kcore.u64(f + l.func_old_name).map_err(ferr)?;
        funcs.push(Func {
            old_name: k.kcore.cstr_ptr(old_name, 256).map_err(ferr)?,
            old_func: code(l.func_old)?,
            new_func: code(l.func_new)?,
            patched: k.kcore.read_u8(f + l.func_patched).map_err(ferr)? != 0,
            nop: match l.func_nop {
                Some(off) => k.kcore.read_u8(f + off).map_err(ferr)? != 0,
                None => false,
            },
        });
    }
    Ok(Object {
        name,
        patched: k.kcore.read_u8(o + l.obj_patched).map_err(err)? != 0,
        funcs,
    })
}

fn observed(p: &Patch) -> Observed {
    let funcs: Vec<_> = p
        .objects
        .iter()
        .flat_map(|o| {
            o.funcs.iter().map(move |f| {
                json!({
                    "object":       o.name.as_deref().unwrap_or("vmlinux"),
                    "old_name":     f.old_name,
                    "old_func":     f.old_func.as_ref().map(CodeRef::display),
                    "new_func":     f.new_func.as_ref().map(CodeRef::display),
                    "new_func_ref": f.new_func.as_ref().map(CodeRef::to_json),
                    "patched":      f.patched,
                    "nop":          f.nop,
                })
            })
        })
        .collect();
    Observed {
        class: HookClass::Livepatch,
        kernel_ref: KernelRef::Module(p.name.clone()),
        attach_point: None,
        raw: json!({
            "klp_patch": format!("{:#x}", p.addr),
            "name":      p.name,
            "enabled":   p.enabled,
            "replace":   p.replace,
            "forced":    p.forced,
            "objects":   p.objects.iter().map(|o| json!({
                "name": o.name.as_deref().unwrap_or("vmlinux"),
                "patched": o.patched,
            })).collect::<Vec<_>>(),
            "funcs":     funcs,
        }),
    }
}

pub struct KmemLivepatch;

impl Collector for KmemLivepatch {
    fn name(&self) -> &'static str {
        "kmem_livepatch"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::Other
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        self.collect_with_gaps().map(|(o, _)| o)
    }
    fn collect_with_gaps(&self) -> Result<(Vec<Observed>, Vec<String>), CollectError> {
        let k = super::get()?;
        let (patches, gaps) = walk(k).map_err(CollectError::Skipped)?;
        Ok((patches.iter().map(observed).collect(), gaps))
    }
}

#[cfg(test)]
mod tests {
    use super::super::Backing;
    use super::*;

    #[test]
    fn one_observation_per_patch_with_its_functions() {
        let new = CodeRef {
            addr: 0xffffffffc0002000,
            symbol: Some("lp_cmdline".into()),
            module: Some("hgn_lp".into()),
            backing: Backing::Kallsyms,
        };
        let p = Patch {
            addr: 0xffffffffc0003000,
            name: "hgn_lp".into(),
            enabled: true,
            replace: false,
            forced: Some(false),
            objects: vec![Object {
                name: None,
                patched: true,
                funcs: vec![Func {
                    old_name: "cmdline_proc_show".into(),
                    old_func: None,
                    new_func: Some(new),
                    patched: true,
                    nop: false,
                }],
            }],
        };
        let o = observed(&p);
        assert_eq!(o.kernel_ref, KernelRef::Module("hgn_lp".into()));
        assert_eq!(o.raw["enabled"], true);
        assert_eq!(o.raw["funcs"][0]["object"], "vmlinux");
        assert_eq!(o.raw["funcs"][0]["new_func"], "lp_cmdline [hgn_lp]");
        assert_eq!(o.raw["funcs"][0]["new_func_ref"]["backing"], "kallsyms");
    }

    #[test]
    fn collects_or_skips() {
        match KmemLivepatch.collect() {
            Ok(_) | Err(CollectError::Skipped(_)) => {}
            Err(CollectError::Failed(e)) => panic!("unexpected Failed: {e}"),
        }
    }
}
