//! LSM hooks, from the kernel's hook tables in memory.
//!
//! Security modules register their hooks once, at boot, and can't be loaded
//! as modules; the tables are `__ro_after_init`. A hook pointing into a
//! loadable module, or at code kallsyms can't name, was put there afterwards.
//!
//! - 6.12+: `static_calls_table` holds, for each hook, `MAX_LSM_COUNT` slots
//!   of a static call, the `security_hook_list` that claimed it and an
//!   "active" static key. The call site jumps through the static call, so its
//!   target must be the claiming hook's function; a slot no LSM claimed must
//!   be inactive with no target.
//! - Older kernels: `security_hook_heads` holds one hlist per hook, each entry
//!   a `security_hook_list` pointing back at its own list head.
//!
//! One observation per LSM (`lsm:selinux`, `lsm:bpf`, ...) with every slot it
//! holds; anomalous unclaimed slots are reported as `lsm:unclaimed`.

use std::collections::{BTreeMap, HashMap};

use huginn_core::{CollectError, Collector, HookClass, KernelRef, Observed, SourceGroup};
use serde_json::json;

use super::btf::BtfError;
use super::{CodeRef, Kmem};

const MAX_ENTRIES: usize = 64;
pub const UNCLAIMED: &str = "unclaimed";

#[derive(Debug)]
pub struct Slot {
    pub hook: String,
    pub index: usize,
    /// `None`: no LSM claims the slot.
    pub lsm: Option<String>,
    pub func: Option<CodeRef>,
    /// Static-call kernels: whether the slot's static key is on.
    pub active: Option<bool>,
    pub static_call: Option<CodeRef>,
    /// Older kernels: whether the entry points back at the list it is on.
    pub head_matches: Option<bool>,
}

impl Slot {
    pub fn static_call_matches(&self) -> Option<bool> {
        let call = self.static_call.as_ref().map(|c| c.addr);
        match (&self.func, self.active) {
            (Some(f), Some(_)) => Some(call == Some(f.addr)),
            (None, Some(active)) => Some(call.is_none() && !active),
            _ => None,
        }
    }
}

/// Name of the LSM behind a `security_hook_list`, cached by string address.
struct Names<'a> {
    k: &'a Kmem,
    cache: HashMap<u64, String>,
}

impl Names<'_> {
    fn get(&mut self, ptr: u64) -> Result<String, String> {
        if let Some(n) = self.cache.get(&ptr) {
            return Ok(n.clone());
        }
        let n = self
            .k
            .kcore
            .cstr_ptr(ptr, 64)
            .map_err(|e| format!("LSM name at {ptr:#x}: {e}"))?;
        self.cache.insert(ptr, n.clone());
        Ok(n)
    }
}

/// Where a `security_hook_list` keeps its function and LSM name.
struct HookList {
    hook: u64,
    /// `lsmid->name` (6.8+) or `lsm`.
    lsm: u64,
    lsm_via_id: Option<u64>,
}

fn hook_list(k: &Kmem) -> Result<HookList, String> {
    let b = &k.btf;
    let e = |e: BtfError| e.to_string();
    let hook = b.offset_of("security_hook_list", "hook").map_err(e)?;
    Ok(match b.offset_of("security_hook_list", "lsmid") {
        Ok(lsmid) => HookList {
            hook,
            lsm: lsmid,
            lsm_via_id: Some(b.offset_of("lsm_id", "name").map_err(e)?),
        },
        Err(_) => HookList {
            hook,
            lsm: b.offset_of("security_hook_list", "lsm").map_err(e)?,
            lsm_via_id: None,
        },
    })
}

fn read_hl(
    k: &Kmem,
    l: &HookList,
    names: &mut Names,
    hl: u64,
) -> Result<(CodeRef, String), String> {
    let err = |e: std::io::Error| format!("security_hook_list {hl:#x}: {e}");
    let func = k.kcore.u64(hl + l.hook).map_err(err)?;
    let mut name = k.kcore.u64(hl + l.lsm).map_err(err)?;
    if let Some(off) = l.lsm_via_id {
        name = k.kcore.u64(name + off).map_err(err)?;
    }
    Ok((k.resolve_code(func), names.get(name)?))
}

pub fn walk(k: &Kmem) -> Result<(Vec<Slot>, Vec<String>), String> {
    if k.btf.has_struct("lsm_static_calls_table") {
        walk_static_calls(k)
    } else {
        walk_hook_heads(k)
    }
}

fn walk_static_calls(k: &Kmem) -> Result<(Vec<Slot>, Vec<String>), String> {
    let b = &k.btf;
    let e = |e: BtfError| e.to_string();
    let table = k.global("static_calls_table")?;
    let hl_layout = hook_list(k)?;
    let size = b.struct_size("lsm_static_call").map_err(e)?;
    let off_key = b.offset_of("lsm_static_call", "key").map_err(e)?;
    let off_hl = b.offset_of("lsm_static_call", "hl").map_err(e)?;
    let off_active = b.offset_of("lsm_static_call", "active").map_err(e)?;
    let off_func = b.offset_of("static_call_key", "func").map_err(e)?;
    let off_enabled = b.offset_of("static_key_false", "key.enabled").map_err(e)?;
    let mut names = Names {
        k,
        cache: HashMap::new(),
    };
    let mut out = Vec::new();
    let mut gaps = Vec::new();
    for (hook, off) in b.members("lsm_static_calls_table").map_err(e)? {
        let n = b.array_len("lsm_static_calls_table", &hook).map_err(e)? as u64;
        for i in 0..n {
            let slot = table + off + i * size;
            match read_static_slot(
                k,
                &hl_layout,
                &mut names,
                slot,
                [off_key, off_hl, off_active, off_func, off_enabled],
            ) {
                Ok(Some((lsm, func, active, static_call))) => out.push(Slot {
                    hook: hook.clone(),
                    index: i as usize,
                    lsm,
                    func,
                    active: Some(active),
                    static_call,
                    head_matches: None,
                }),
                Ok(None) => {}
                Err(err) => gaps.push(format!("{hook}[{i}]: {err}")),
            }
        }
    }
    Ok((out, gaps))
}

type StaticSlot = (Option<String>, Option<CodeRef>, bool, Option<CodeRef>);

/// `None` for an unclaimed, inactive slot with no target: the normal empty slot.
fn read_static_slot(
    k: &Kmem,
    l: &HookList,
    names: &mut Names,
    slot: u64,
    [off_key, off_hl, off_active, off_func, off_enabled]: [u64; 5],
) -> Result<Option<StaticSlot>, String> {
    let err = |e: std::io::Error| format!("lsm_static_call {slot:#x}: {e}");
    let key = k.kcore.u64(slot + off_key).map_err(err)?;
    let hl = k.kcore.u64(slot + off_hl).map_err(err)?;
    let active = match k.kcore.u64(slot + off_active).map_err(err)? {
        0 => false,
        a => k.kcore.u32(a + off_enabled).map_err(err)? as i32 > 0,
    };
    let call = match key {
        0 => 0,
        key => k.kcore.u64(key + off_func).map_err(err)?,
    };
    let static_call = (call != 0).then(|| k.resolve_code(call));
    if hl == 0 {
        if call == 0 && !active {
            return Ok(None);
        }
        return Ok(Some((None, None, active, static_call)));
    }
    let (func, lsm) = read_hl(k, l, names, hl)?;
    Ok(Some((Some(lsm), Some(func), active, static_call)))
}

fn walk_hook_heads(k: &Kmem) -> Result<(Vec<Slot>, Vec<String>), String> {
    let b = &k.btf;
    let e = |e: BtfError| e.to_string();
    let heads = k.global("security_hook_heads")?;
    let hl_layout = hook_list(k)?;
    let off_list = b.offset_of("security_hook_list", "list").map_err(e)?;
    let off_head = b.offset_of("security_hook_list", "head").map_err(e)?;
    let mut names = Names {
        k,
        cache: HashMap::new(),
    };
    let mut out = Vec::new();
    let mut gaps = Vec::new();
    for (hook, off) in b.members("security_hook_heads").map_err(e)? {
        let head = heads + off;
        let mut node = match k.kcore.u64(head) {
            Ok(n) => n,
            Err(err) => {
                gaps.push(format!("security_hook_heads.{hook}: {err}"));
                continue;
            }
        };
        let mut i = 0;
        while node != 0 {
            if i >= MAX_ENTRIES {
                gaps.push(format!("{hook}: more than {MAX_ENTRIES} entries, stopped"));
                break;
            }
            let hl = node - off_list;
            let mut read = || -> Result<Slot, String> {
                let back = k
                    .kcore
                    .u64(hl + off_head)
                    .map_err(|e| format!("security_hook_list {hl:#x}: {e}"))?;
                let (func, lsm) = read_hl(k, &hl_layout, &mut names, hl)?;
                Ok(Slot {
                    hook: hook.clone(),
                    index: i,
                    lsm: Some(lsm),
                    func: Some(func),
                    active: None,
                    static_call: None,
                    head_matches: Some(back == head),
                })
            };
            match read() {
                Ok(s) => out.push(s),
                Err(err) => gaps.push(format!("{hook}[{i}]: {err}")),
            }
            node = match k.kcore.u64(node) {
                Ok(n) => n,
                Err(err) => {
                    gaps.push(format!("{hook}: node {node:#x}: {err}; list cut short"));
                    break;
                }
            };
            i += 1;
        }
    }
    Ok((out, gaps))
}

fn observations(slots: &[Slot]) -> Vec<Observed> {
    let mut by_lsm: BTreeMap<&str, Vec<&Slot>> = BTreeMap::new();
    for s in slots {
        by_lsm
            .entry(s.lsm.as_deref().unwrap_or(UNCLAIMED))
            .or_default()
            .push(s);
    }
    by_lsm
        .into_iter()
        .map(|(lsm, slots)| {
            let entries: Vec<_> = slots
                .iter()
                .map(|s| {
                    // The target only says something when it isn't the hook's function.
                    let odd = s.static_call_matches() == Some(false);
                    json!({
                        "hook":                s.hook,
                        "slot":                s.index,
                        "func":                s.func.as_ref().map(CodeRef::display),
                        "func_ref":            s.func.as_ref().map(CodeRef::to_json),
                        "active":              s.active,
                        "static_call_matches": s.static_call_matches(),
                        "static_call":         odd.then(|| s.static_call.as_ref().map(CodeRef::display)).flatten(),
                        "static_call_ref":     odd.then(|| s.static_call.as_ref().map(CodeRef::to_json)).flatten(),
                        "head_matches":        s.head_matches,
                    })
                })
                .collect();
            Observed {
                class: HookClass::Lsm,
                kernel_ref: KernelRef::Other(format!("lsm:{lsm}")),
                attach_point: None,
                raw: json!({
                    "lsm":          lsm,
                    "hooks":        entries.len(),
                    // Only static-call kernels turn slots on and off.
                    "active_hooks": slots.iter().any(|s| s.active.is_some())
                        .then(|| slots.iter().filter(|s| s.active == Some(true)).count()),
                    "slots":        entries,
                }),
            }
        })
        .collect()
}

pub struct KmemLsm;

impl Collector for KmemLsm {
    fn name(&self) -> &'static str {
        "kmem_lsm"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::Other
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        self.collect_with_gaps().map(|(o, _)| o)
    }
    fn collect_with_gaps(&self) -> Result<(Vec<Observed>, Vec<String>), CollectError> {
        let k = super::get()?;
        let (slots, gaps) = walk(k).map_err(CollectError::Skipped)?;
        Ok((observations(&slots), gaps))
    }
}

#[cfg(test)]
mod tests {
    use super::super::Backing;
    use super::*;

    fn code(addr: u64, sym: &str) -> CodeRef {
        CodeRef {
            addr,
            symbol: Some(sym.into()),
            module: None,
            backing: Backing::Kallsyms,
        }
    }

    fn slot(lsm: Option<&str>, func: Option<u64>, active: bool, call: Option<u64>) -> Slot {
        Slot {
            hook: "file_open".into(),
            index: 0,
            lsm: lsm.map(String::from),
            func: func.map(|f| code(f, "selinux_file_open")),
            active: Some(active),
            static_call: call.map(|c| code(c, "x")),
            head_matches: None,
        }
    }

    #[test]
    fn static_call_must_target_the_claiming_hook() {
        assert_eq!(
            slot(Some("selinux"), Some(1), true, Some(1)).static_call_matches(),
            Some(true)
        );
        // BPF LSM turns slots off and on; the target stays.
        assert_eq!(
            slot(Some("bpf"), Some(1), false, Some(1)).static_call_matches(),
            Some(true)
        );
        assert_eq!(
            slot(Some("selinux"), Some(1), true, Some(2)).static_call_matches(),
            Some(false)
        );
        assert_eq!(
            slot(None, None, true, Some(2)).static_call_matches(),
            Some(false)
        );
        assert_eq!(
            slot(None, None, false, None).static_call_matches(),
            Some(true)
        );
    }

    #[test]
    fn one_observation_per_lsm() {
        let slots = [
            slot(Some("selinux"), Some(1), true, Some(1)),
            slot(Some("bpf"), Some(3), false, Some(3)),
            slot(Some("selinux"), Some(1), true, Some(1)),
            slot(None, None, true, Some(2)),
        ];
        let obs = observations(&slots);
        let refs: Vec<_> = obs.iter().map(|o| o.kernel_ref.clone()).collect();
        assert_eq!(
            refs,
            vec![
                KernelRef::Other("lsm:bpf".into()),
                KernelRef::Other("lsm:selinux".into()),
                KernelRef::Other("lsm:unclaimed".into()),
            ]
        );
        assert_eq!(obs[0].raw["active_hooks"], 0);
        assert_eq!(obs[1].raw["active_hooks"], 2);
        assert_eq!(obs[1].raw["hooks"], 2);
        assert_eq!(
            obs[1].raw["slots"][0]["static_call"],
            serde_json::Value::Null
        );
        assert_eq!(obs[2].raw["slots"][0]["static_call"], "x");
        assert_eq!(obs[2].raw["slots"][0]["static_call_matches"], false);
    }

    #[test]
    fn collects_or_skips() {
        match KmemLsm.collect() {
            Ok(_) | Err(CollectError::Skipped(_)) => {}
            Err(CollectError::Failed(e)) => panic!("unexpected Failed: {e}"),
        }
    }
}
