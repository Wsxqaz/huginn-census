//! Cross-source consistency checks.
//!
//! After all collectors have run and observations are merged, this pass looks
//! for hooks that appear in some independent source groups but not others.
//! Such disagreements are a strong signal of evasion or tampering.
//!
//! # Rules applied
//!
//! For `BpfProg` hooks:
//! - **B seen, A not seen** — symbol in kallsyms but prog not IDR-enumerable.
//!   The IDR is the authoritative kernel list; if it's missing a prog that
//!   kallsyms shows, the IDR has been manipulated.  → `Inconsistent`.
//! - **C seen, A not seen** — a process holds an open fd for the prog, but the
//!   prog doesn't appear in the IDR walk.  Same root cause.  → `Inconsistent`.
//!
//! Before these run, [`fold_bpf_subprogs`] moves the kallsyms symbols of
//! BPF-to-BPF subprograms onto their program's hook. A subprogram's symbol
//! carries its own tag, which the IDR never lists, but its address is one of
//! the program's `jited_ksyms`. A symbol no IDR program claims stays where it
//! is and is still B-not-A.
//!
//! # Benign-disagreement exceptions
//! - **A seen, B not seen** — normal when JIT is off (`bpf_jit_enable=0`).
//!   We only check this if group B actually produced at least one result
//!   elsewhere in the same scan (proving JIT and kallsyms are working).
//!   Even then, absence in kallsyms alone doesn't set `Inconsistent`; a
//!   dedicated "A-not-in-B" flag can be added in a later milestone.
//! - **A seen, C not seen** — normal for pinned progs or progs held by the
//!   kernel itself.  The `Orphan` flag (set by attribution) covers this case.
//!
//! For `Kprobe` hooks:
//! - **trace kprobe without a kernel kprobe** — every `p:`/`r:` event in
//!   tracefs `dynamic_events` (the `dyn_event_list`) registers a kprobe in
//!   `kprobe_table` when it is created, even while disabled, and that table is
//!   what `kprobes/list` prints. A trace kprobe whose function has fewer
//!   entries of its type in `kprobes/list` was hidden from one of the two
//!   lists. → `Inconsistent`. The reverse is normal: BPF perf kprobes and
//!   modules calling `register_kprobe` never appear in `dynamic_events`.
//!   Probes on a module symbol (`mod:sym`) are skipped, because they stay
//!   unregistered until the module loads. fprobes use ftrace, not kprobes.
//! - **kprobe_table read from memory against kprobes/list** — the list is
//!   the table printed by a show function, so both hold the same probes of
//!   each type. A different count → `Inconsistent`.
//! - a kprobe handler that kallsyms can't name → `Inconsistent` and
//!   `Flag::UnbackedCode`.
//!
//! For `Livepatch` hooks, `sys_livepatch` (the patch kobjects) against
//! `kmem_livepatch` (`klp_patches`): a patch registered in memory but missing
//! from sysfs, or the reverse → `Inconsistent`. A replacement function that
//! kallsyms can't name → `Inconsistent` and `Flag::UnbackedCode`.
//!
//! For `KernelModule` hooks, four views that read different structures:
//! `/proc/modules` and `kmem_module_list` (the `modules` list, through the
//! show function and directly from memory), `kmem_mod_tree` (the address
//! lookup tree) and `sys_module` (module kobjects). A module seen by some and
//! missing from others that ran → `Inconsistent`. Unlinking from `modules`
//! hides a module from lsmod and kallsyms but not from `mod_tree` or sysfs.
//!
//! The views of modules and of livepatches are read one after another, so a
//! module that loads or unloads mid-scan is in some and not others. When
//! views disagree, [`crate::scan`] reads them all again after the rest of
//! the scan ([`Reread`]), and only a disagreement the second read repeats is
//! `Inconsistent`. A module hidden from a list stays hidden from it.
//!
//! For `Ftrace` hooks, `enabled_functions` (the patched call sites) against
//! `kmem_ftrace_ops` (the registered callbacks and their filters):
//! - a patched function no ftrace_ops filter covers, or an enabled ops filter
//!   entry `enabled_functions` doesn't list → `Inconsistent`. Skipped while
//!   any enabled ops has an empty filter, since that patches every function.
//! - a callback that kallsyms can't name → `Inconsistent` and
//!   `Flag::UnbackedCode`, whether it lies in a hidden module's memory or in
//!   no module at all.
//!
//! For `Netfilter` hooks, `nfnetlink_hooks` (the netlink dump) against
//! `kmem_nf_hooks` (each namespace's `nf_hook_entries` read from memory):
//! - per namespace and (family, hook), a different number of entries in the
//!   two views → `Inconsistent`. Memory sightings in namespaces nfnetlink could
//!   not query (no process, fd or mount reaches them) are not compared.
//! - an entry whose function or private data differ from the `nf_hook_ops` it
//!   was registered from has been patched in place → `Inconsistent`. nfnetlink
//!   prints the ops, so it can't see this.
//! - a hook function that kallsyms can't name → `Inconsistent` and
//!   `Flag::UnbackedCode`, as for ftrace callbacks.
//!
//! For `Tracepoint` hooks, `kmem_tracepoints` (each tracepoint's probes and
//! static call, read from memory):
//! - a static call that points neither at the only probe nor, with none or
//!   several, at the tracepoint's iterator was patched to run code the probe
//!   list doesn't show → `Inconsistent`.
//! - a probe or static call target that kallsyms can't name → `Inconsistent`
//!   and `Flag::UnbackedCode`.
//!
//! For `Lsm` hooks, `kmem_lsm` (the LSM hook tables, one observation per LSM):
//! - LSMs are built in and register at boot, so a hook function in a loadable
//!   module → `Inconsistent`.
//! - 6.12+: a slot whose static call doesn't target the function of the LSM
//!   that claimed it, or an unclaimed slot that is active or has a target →
//!   `Inconsistent`. Older kernels: an entry on a hook list it doesn't point
//!   back at → `Inconsistent`.
//! - a hook function or static call target kallsyms can't name →
//!   `Inconsistent` and `Flag::UnbackedCode`.
//!
//! For `Notifier` hooks, `kmem_notifiers` (callbacks on well-known notifier
//! chains, one hook per chain and owning module): a callback kallsyms can't
//! name → `Inconsistent` and `Flag::UnbackedCode`.
//!
//! For `InlineHook` hooks, `kmem_text_entries` (core-kernel function entries
//! whose first instructions jump or call into module or unbacked memory):
//! - core code never links to a module, so such an entry was rewritten at run
//!   time. The one hook API that may leave it is an ftrace direct call, which
//!   `enabled_functions` lists. An entry `enabled_functions` doesn't list →
//!   `Inconsistent`. Not compared when `enabled_functions` didn't run.
//! - a target kallsyms can't name → `Inconsistent` and `Flag::UnbackedCode`.
//!
//! # NotFiring / heartbeat
//! A BPF prog with `run_cnt == 0` and `run_time_ns == 0` has never been
//! triggered since it was loaded.  This may indicate a misconfigured hook or
//! a dormant backdoor.  → `Flag::NotFiring`.  The counters only advance while
//! `kernel.bpf_stats_enabled=1`, so the flag is set only when group A saw
//! stats on (`stats_enabled` in its raw data).
//!
//! # Unpatched attach sites
//! Two switches unhook registered hooks without unregistering them:
//! `kernel.ftrace_enabled=0` unpatches every function (BPF trampolines and
//! ftrace-based kprobes stop, their links and probes stay), and
//! `kprobes/enabled=0` disarms every kprobe (`kprobes/list` still lists it).
//! The scan's [`HostInfo`](crate::report::HostInfo) carries both, and a hook
//! they leave unpatched gets `Flag::Unpatched`. Without a switch, a hook whose
//! patch is missing from `enabled_functions` gets it too:
//! - a BPF tracing link (fentry, fexit, fmod_ret, LSM) on a kernel function
//!   whose trampoline `bpf_trampoline_<key>` no direct call goes to. The kernel
//!   keys a trampoline `btf_obj_id << 32 | 0x80000000 | btf_id`, and the link
//!   reports `target_obj_id` and `target_btf_id`. Links on BPF programs
//!   (freplace, fentry on a program) are patched by text_poke, not ftrace,
//!   and are not checked.
//! - a `[FTRACE]` kprobe, neither disabled nor gone, on a function
//!   `enabled_functions` doesn't list.
//! - with `ftrace_enabled=0`, an enabled `ftrace_ops` whose functions
//!   `enabled_functions` doesn't list is unpatched rather than `Inconsistent`.
//!
//! # Unreachable BPF LSM programs
//! A BPF LSM program runs through a trampoline on `bpf_lsm_<hook>`, which
//! `security_<hook>()` calls only if the BPF LSM registered at boot. A kernel
//! can have the BPF LSM built in without `bpf` in the `lsm=` list (stock
//! Ubuntu): the program loads, attaches, and its trampoline is patched in,
//! but nothing calls it. An LSM link (`lsm_mac`, `lsm_cgroup`), and the
//! program it attaches, get `Flag::Unreachable` when:
//! - `/sys/kernel/security/lsm` doesn't list `bpf`, or
//! - `kmem_lsm` ran and the LSM hook tables hold no bpf entry for its hook,
//!   or the bpf slot's static key is off.
//!
//! The two views of whether the BPF LSM is registered are also compared:
//! `lsm:bpf` slots in kernel memory while `/sys/kernel/security/lsm` doesn't
//! list `bpf` → `Inconsistent`.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::model::{Flag, Hook, HookClass, KernelRef, SourceGroup, Verdict};

/// Per-scan metadata used by the inconsistency checks.
pub struct ScanMeta {
    /// Source groups where at least one collector returned `Ok` (even empty).
    /// Groups not in this set were either skipped or never attempted.
    pub ran_groups: HashSet<SourceGroup>,
    /// Source groups that produced at least one observation in this scan.
    /// A group in `ran_groups` but not here ran cleanly but found nothing
    /// (e.g. group B when JIT is off).
    pub groups_with_obs: HashSet<SourceGroup>,
    /// Collectors (by name) that returned `Ok`, for checks between sources that
    /// share a group.
    pub ran_sources: HashSet<String>,
    /// Some enabled ftrace_ops has an empty filter, so every function is patched.
    pub ftrace_patches_all: bool,
    /// Functions `enabled_functions` lists as patched by ftrace.
    pub ftrace_sites: HashSet<String>,
    /// Keys of the BPF trampolines `enabled_functions` direct calls go to.
    pub trampolines: HashSet<u64>,
    /// IDs of BPF programs attached to another BPF program, not a kernel function.
    pub progs_on_progs: HashSet<u64>,
    /// `kernel.ftrace_enabled`, if it could be read.
    pub ftrace_enabled: Option<bool>,
    /// debugfs `kprobes/enabled`, if it could be read.
    pub kprobes_enabled: Option<bool>,
    /// Second reads of the [`VIEW_SETS`] whose views disagreed in this scan.
    pub rereads: HashMap<HookClass, Reread>,
    /// Active LSMs from `/sys/kernel/security/lsm`, if it could be read.
    pub active_lsms: Option<Vec<String>>,
    /// LSM hooks the bpf LSM holds in the kernel's hook tables, and whether
    /// each can be called (its static key on; always on before 6.12).
    /// `None` when `kmem_lsm` didn't run.
    pub bpf_lsm_slots: Option<HashMap<String, bool>>,
    /// BPF LSM programs by id, with the LSM hook each attaches to.
    pub lsm_progs: HashMap<u64, String>,
    /// IDs of programs an LSM link (`lsm_mac`, `lsm_cgroup`) attaches.
    pub lsm_linked: HashSet<u64>,
    /// uprobe_multi links in the link IDR, if `bpf_link_idr` ran.
    pub uprobe_multi_links: Option<usize>,
}

/// One more read of a class's views, taken after the scan's.
#[derive(Debug, Default)]
pub struct Reread {
    /// Views that read completely the second time.
    pub ran: HashSet<String>,
    /// Which views saw each object the second time.
    pub seen: HashMap<KernelRef, HashSet<String>>,
}

const DYNAMIC_EVENTS: &str = "tracefs_dynamic_events";
const KPROBES_LIST: &str = "tracefs_kprobes_list";
const MODULE_VIEWS: &[&str] = &[
    "proc_modules",
    "kmem_module_list",
    "kmem_mod_tree",
    "sys_module",
];
const ENABLED_FUNCTIONS: &str = "tracefs_enabled_functions";
const FTRACE_OPS: &str = "kmem_ftrace_ops";
const NFNETLINK: &str = "nfnetlink_hooks";
const NF_MEMORY: &str = "kmem_nf_hooks";
const KPROBES_MEMORY: &str = "kmem_kprobes";
/// Pseudo-modules kallsyms files generated code under.
const GENERATED: &[&str] = &["bpf", "__builtin__ftrace", "__builtin__kprobes"];
const LIVEPATCH_VIEWS: &[&str] = &["sys_livepatch", "kmem_livepatch"];
/// Classes whose objects should be in every one of several views of the
/// same kernel list, and those views.
pub const VIEW_SETS: &[(HookClass, &[&str])] = &[
    (HookClass::KernelModule, MODULE_VIEWS),
    (HookClass::Livepatch, LIVEPATCH_VIEWS),
];
const TRACEPOINTS: &str = "kmem_tracepoints";
const LSM: &str = "kmem_lsm";
const NOTIFIERS: &str = "kmem_notifiers";
const TEXT_ENTRIES: &str = "kmem_text_entries";

/// Functions ftrace says it patched, keyed as `enabled_functions` names them.
pub fn ftrace_sites<'a>(hooks: impl IntoIterator<Item = &'a Hook>) -> HashSet<String> {
    hooks
        .into_iter()
        .filter(|h| h.observations.iter().any(|o| o.source == ENABLED_FUNCTIONS))
        .filter_map(|h| match &h.kernel_ref {
            crate::model::KernelRef::Function(f) => Some(f.clone()),
            _ => None,
        })
        .collect()
}

/// Keys of the BPF trampolines that `enabled_functions` direct calls go to,
/// from targets named `bpf_trampoline_<key>+0x0/0x18d`.
pub fn trampolines<'a>(hooks: impl IntoIterator<Item = &'a Hook>) -> HashSet<u64> {
    hooks
        .into_iter()
        .flat_map(|h| &h.observations)
        .filter(|o| o.source == ENABLED_FUNCTIONS)
        .flat_map(|o| o.raw.get("direct").and_then(|d| d.as_array()))
        .flatten()
        .filter_map(|d| d.get("target")?.as_str()?.strip_prefix("bpf_trampoline_"))
        .filter_map(|k| k.split('+').next()?.parse().ok())
        .collect()
}

/// IDs of BPF programs that attach to another BPF program (freplace, or
/// fentry on a program): the IDR walk reports no kernel BTF object for them.
pub fn progs_on_progs<'a>(hooks: impl IntoIterator<Item = &'a Hook>) -> HashSet<u64> {
    hooks
        .into_iter()
        .filter(|h| h.class == HookClass::BpfProg)
        .flat_map(|h| &h.observations)
        .filter(|o| o.source == PROG_IDR)
        .filter(|o| {
            o.raw.get("prog_type_name").and_then(|t| t.as_str()) == Some("ext")
                || o.raw.get("attach_btf_obj_id").and_then(|v| v.as_u64()) == Some(0)
                    && o.raw.get("prog_type_name").and_then(|t| t.as_str()) == Some("tracing")
        })
        .filter_map(|o| o.raw.get("id").and_then(|v| v.as_u64()))
        .collect()
}

/// BPF LSM programs by id, and the LSM hook each attaches to (`file_open`
/// for `bpf_lsm_file_open`).
pub fn lsm_progs<'a>(hooks: impl IntoIterator<Item = &'a Hook>) -> HashMap<u64, String> {
    hooks
        .into_iter()
        .flat_map(|h| &h.observations)
        .filter(|o| o.source == PROG_IDR)
        .filter(|o| o.raw.get("prog_type_name").and_then(|t| t.as_str()) == Some("lsm"))
        .filter_map(|o| {
            let id = o.raw.get("id")?.as_u64()?;
            let func = o.raw.get("attach_func")?.as_str()?;
            Some((id, func.strip_prefix("bpf_lsm_").unwrap_or(func).to_string()))
        })
        .collect()
}

const LSM_ATTACH_TYPES: &[&str] = &["lsm_mac", "lsm_cgroup"];

fn is_lsm_link(raw: &serde_json::Value) -> bool {
    raw.get("attach_type_name")
        .and_then(|t| t.as_str())
        .is_some_and(|t| LSM_ATTACH_TYPES.contains(&t))
}

/// IDs of programs an LSM link attaches.
pub fn lsm_linked<'a>(hooks: impl IntoIterator<Item = &'a Hook>) -> HashSet<u64> {
    hooks
        .into_iter()
        .flat_map(|h| &h.observations)
        .filter(|o| o.source == LINK_IDR && is_lsm_link(&o.raw))
        .filter_map(|o| o.raw.get("prog_id")?.as_u64())
        .collect()
}

/// The hooks the bpf LSM holds in kernel memory, from `kmem_lsm`'s `lsm:bpf`
/// observation; `None` if `kmem_lsm` didn't run. A slot can be called unless
/// its static key is off.
pub fn bpf_lsm_slots<'a>(
    hooks: impl IntoIterator<Item = &'a Hook>,
    ran_sources: &HashSet<String>,
) -> Option<HashMap<String, bool>> {
    if !ran_sources.contains(LSM) {
        return None;
    }
    let mut slots = HashMap::new();
    for o in hooks
        .into_iter()
        .filter(|h| h.kernel_ref == KernelRef::Other("lsm:bpf".into()))
        .flat_map(|h| &h.observations)
        .filter(|o| o.source == LSM)
    {
        for s in o.raw.get("slots").and_then(|v| v.as_array()).into_iter().flatten() {
            let Some(hook) = s.get("hook").and_then(|v| v.as_str()) else {
                continue;
            };
            let callable = s.get("active").and_then(|v| v.as_bool()) != Some(false);
            let e = slots.entry(hook.to_string()).or_insert(false);
            *e |= callable;
        }
    }
    Some(slots)
}

/// True if an enabled ftrace_ops patches every function. Computed over all hooks
/// before the per-hook checks.
pub fn ftrace_patches_all<'a>(hooks: impl IntoIterator<Item = &'a Hook>) -> bool {
    hooks.into_iter().flat_map(|h| &h.observations).any(|o| {
        o.source == FTRACE_OPS
            && o.raw.get("filter").and_then(|f| f.as_str()) == Some("all")
            && o.raw.get("enabled").and_then(|e| e.as_bool()) != Some(false)
    })
}

const PROG_IDR: &str = "bpf_prog_idr";
const LINK_IDR: &str = "bpf_link_idr";
const BPF_KALLSYMS: &str = "bpf_kallsyms";

fn parse_addr(v: &serde_json::Value) -> Option<u64> {
    let a = u64::from_str_radix(v.as_str()?.trim_start_matches("0x"), 16).ok()?;
    // A zero address is a hidden one (kptr_restrict) and identifies nothing.
    (a != 0).then_some(a)
}

/// Move kallsyms symbols of BPF-to-BPF subprograms onto the hook of the
/// program that contains them, marked `"subprog": true`.
///
/// The kernel gives each subprogram its own `bpf_prog_<tag>_<func>` symbol
/// under the subprogram's own tag, so without this every subprogram would be
/// a hook of its own, seen by kallsyms and missing from the IDR. A symbol is
/// a subprogram when its address is in some IDR program's `jited_ksyms`. A
/// hook left with no observations is removed.
pub fn fold_bpf_subprogs(hooks: &mut BTreeMap<(HookClass, KernelRef), Hook>) {
    let mut parent_of: HashMap<u64, (HookClass, KernelRef)> = HashMap::new();
    for (key, hook) in hooks.iter() {
        if key.0 != HookClass::BpfProg {
            continue;
        }
        for o in hook.observations.iter().filter(|o| o.source == PROG_IDR) {
            let addrs = o.raw.get("jited_ksyms").and_then(|v| v.as_array());
            for a in addrs.into_iter().flatten().filter_map(parse_addr) {
                parent_of.entry(a).or_insert_with(|| key.clone());
            }
        }
    }
    if parent_of.is_empty() {
        return;
    }

    let mut moved: Vec<((HookClass, KernelRef), crate::model::Observation)> = Vec::new();
    for (key, hook) in hooks.iter_mut() {
        if key.0 != HookClass::BpfProg {
            continue;
        }
        for mut o in std::mem::take(&mut hook.observations) {
            let parent = (o.source == BPF_KALLSYMS)
                .then(|| o.raw.get("addr").and_then(parse_addr))
                .flatten()
                .and_then(|a| parent_of.get(&a))
                .filter(|parent| *parent != key);
            match parent {
                Some(parent) => {
                    o.raw["subprog"] = true.into();
                    moved.push((parent.clone(), o));
                }
                None => hook.observations.push(o),
            }
        }
    }
    hooks.retain(|_, h| !h.observations.is_empty());
    for (parent, o) in moved {
        if let Some(h) = hooks.get_mut(&parent) {
            h.observations.push(o);
        }
    }
}

/// Apply consistency checks to one hook.
pub fn check_hook(hook: &mut Hook, meta: &ScanMeta) {
    if matches!(hook.class, HookClass::BpfProg | HookClass::BpfLink) {
        check_bpf_visibility(hook, meta);
    }
    match hook.class {
        HookClass::BpfLink => {
            check_trampoline(hook, meta);
            check_lsm_reachable(hook, meta);
        }
        HookClass::BpfProg => {
            check_lsm_reachable(hook, meta);
            check_cgroup_reach(hook);
        }
        HookClass::Kprobe => {
            check_kprobe_armed(hook, meta);
            check_kprobe_table(hook, meta);
            check_kprobe_memory(hook, meta);
            check_code(
                hook,
                KPROBES_MEMORY,
                &[
                    ("pre_handler", "pre_handler_ref"),
                    ("post_handler", "post_handler_ref"),
                    ("handler", "handler_ref"),
                    ("entry_handler", "entry_handler_ref"),
                ],
                "kprobe handler",
            );
        }
        HookClass::KernelModule => check_views(hook, meta, MODULE_VIEWS, "module"),
        HookClass::Livepatch => {
            check_views(hook, meta, LIVEPATCH_VIEWS, "livepatch");
            check_code(
                hook,
                "kmem_livepatch",
                &[("/funcs/*/new_func", "/funcs/*/new_func_ref")],
                "replacement function",
            );
        }
        HookClass::Ftrace => {
            check_ftrace_views(hook, meta);
            check_code(
                hook,
                FTRACE_OPS,
                &[("callback", "callback_ref")],
                "callback",
            );
        }
        HookClass::Netfilter => {
            check_nf_views(hook, meta);
            check_code(
                hook,
                NF_MEMORY,
                &[("hook", "hook_ref"), ("entry_hook", "entry_hook_ref")],
                "hook function",
            );
        }
        HookClass::Tracepoint => {
            check_tracepoint_call(hook);
            check_code(
                hook,
                TRACEPOINTS,
                &[("probe", "probe_ref")],
                "tracepoint probe",
            );
            check_code(
                hook,
                TRACEPOINTS,
                &[("static_call", "static_call_ref")],
                "static call target",
            );
        }
        HookClass::Lsm => {
            check_lsm_slots(hook);
            check_bpf_lsm_views(hook, meta);
            check_code(
                hook,
                LSM,
                &[
                    ("/slots/*/func", "/slots/*/func_ref"),
                    ("/slots/*/static_call", "/slots/*/static_call_ref"),
                ],
                "LSM hook function",
            );
        }
        HookClass::Uprobe => {
            note_uprobe_target(hook);
            check_uprobe_reachable(hook, meta);
            check_uprobe_multi_hidden(hook, meta);
            check_code(
                hook,
                UPROBES_MEMORY,
                &[
                    ("/consumers/*/handler", "/consumers/*/handler_ref"),
                    ("/consumers/*/ret_handler", "/consumers/*/ret_handler_ref"),
                ],
                "uprobe handler",
            );
        }
        HookClass::Notifier => check_code(
            hook,
            NOTIFIERS,
            &[("/callbacks/*/func", "/callbacks/*/func_ref")],
            "notifier callback",
        ),
        HookClass::InlineHook => {
            check_inline_hook(hook, meta);
            check_code(
                hook,
                TEXT_ENTRIES,
                &[("target", "target_ref")],
                "entry target",
            );
        }
        _ => {}
    }
    check_not_firing(hook);
}

/// A core function's entry leads into module memory. Only an ftrace direct
/// call puts that there through an API, and ftrace lists it.
fn check_inline_hook(hook: &mut Hook, meta: &ScanMeta) {
    if !meta.ran_sources.contains(ENABLED_FUNCTIONS) {
        return;
    }
    let crate::model::KernelRef::Function(f) = &hook.kernel_ref else {
        return;
    };
    if meta.ftrace_sites.contains(f) {
        return;
    }
    let why: Vec<String> = hook
        .observations
        .iter()
        .filter(|o| o.source == TEXT_ENTRIES)
        .map(|o| {
            format!(
                "{f}+{:#x} is a {} to {}, but ftrace doesn't list {f} as patched and no hook API reaches it",
                o.raw["offset"].as_u64().unwrap_or(0),
                o.raw["instruction"].as_str().unwrap_or("?"),
                o.raw["target"].as_str().unwrap_or("?"),
            )
        })
        .collect();
    for w in why {
        mark_inconsistent(hook, w);
    }
}

fn mark_inconsistent(hook: &mut Hook, why: String) {
    hook.verdict = Verdict::Inconsistent;
    let text = match hook.props.get("inconsistency").and_then(|v| v.as_str()) {
        Some(prev) => format!("{prev}; {why}"),
        None => why,
    };
    hook.props.insert("inconsistency".into(), text.into());
}

/// A hook seen by some of `views` and missing from others that ran.
fn check_views(hook: &mut Hook, meta: &ScanMeta, views: &[&str], noun: &str) {
    let Some((seen, missing)) = views_disagree(hook, views, &meta.ran_sources) else {
        return;
    };
    // The object loaded or went away between the views' first reads
    if let Some(again) = meta.rereads.get(&hook.class) {
        let saw = again.seen.get(&hook.kernel_ref);
        if disagreement(views, &again.ran, |v| saw.is_some_and(|s| s.contains(v))).is_none() {
            return;
        }
    }
    mark_inconsistent(
        hook,
        format!(
            "{noun} seen by {} but missing from {}",
            seen.join(", "),
            missing.join(", ")
        ),
    );
}

/// The views that saw `hook` and those that ran but didn't, if both are some.
pub fn views_disagree<'a>(
    hook: &Hook,
    views: &[&'a str],
    ran: &HashSet<String>,
) -> Option<(Vec<&'a str>, Vec<&'a str>)> {
    disagreement(views, ran, |v| {
        hook.observations.iter().any(|o| o.source == v)
    })
}

fn disagreement<'a>(
    views: &[&'a str],
    ran: &HashSet<String>,
    saw: impl Fn(&str) -> bool,
) -> Option<(Vec<&'a str>, Vec<&'a str>)> {
    let seen: Vec<&str> = views.iter().copied().filter(|v| saw(v)).collect();
    let missing: Vec<&str> = views
        .iter()
        .copied()
        .filter(|v| ran.contains(*v) && !seen.contains(v))
        .collect();
    (!seen.is_empty() && !missing.is_empty()).then_some((seen, missing))
}

fn check_ftrace_views(hook: &mut Hook, meta: &ScanMeta) {
    let patched = hook
        .observations
        .iter()
        .any(|o| o.source == ENABLED_FUNCTIONS);
    let ops = hook.observations.iter().filter(|o| o.source == FTRACE_OPS);
    let has_ops = ops.clone().next().is_some();
    let has_enabled_ops = ops
        .clone()
        .any(|o| o.raw.get("enabled").and_then(|e| e.as_bool()) == Some(true));
    // ftrace_enabled=0 empties enabled_functions and leaves every ops enabled.
    if meta.ftrace_enabled == Some(false) {
        if has_enabled_ops && !patched {
            mark_unpatched(hook, "ftrace_enabled=0".into());
        }
        return;
    }
    if meta.ftrace_patches_all
        || !meta.ran_sources.contains(ENABLED_FUNCTIONS)
        || !meta.ran_sources.contains(FTRACE_OPS)
    {
        return;
    }
    if patched && !has_ops {
        mark_inconsistent(
            hook,
            "patched in enabled_functions, but no registered ftrace_ops filter covers it".into(),
        );
    } else if has_enabled_ops && !patched {
        mark_inconsistent(
            hook,
            "an enabled ftrace_ops patches it, but enabled_functions doesn't list it".into(),
        );
    }
}

/// Flag code pointers nothing the kernel lists accounts for: no kallsyms
/// symbol and no module on the module list (`module_list` backing is a listed
/// module with a stripped symbol table, which is backed). `fields` are
/// (display, ref) pairs in the raw data of `source`'s observations: member
/// names, or `/array/*/member` for one pair per array element.
fn check_code(hook: &mut Hook, source: &str, fields: &[(&str, &str)], noun: &str) {
    let mut unbacked = Vec::new();
    for o in hook.observations.iter().filter(|o| o.source == source) {
        for &(display, reference) in fields {
            for (code, r) in code_pairs(&o.raw, display, reference) {
                match r["backing"].as_str() {
                    Some("module_memory_only") => unbacked.push((
                        code.clone(),
                        format!(
                            "{noun} {code} lies in module {}, which is in kernel memory but not on the module list",
                            r["module"].as_str().unwrap_or("?")
                        ),
                    )),
                    Some("none") => unbacked.push((
                        code.clone(),
                        format!("{noun} {code} is in no module and has no symbol"),
                    )),
                    _ => {}
                }
            }
        }
    }
    unbacked.sort();
    unbacked.dedup();
    for (code, why) in unbacked {
        let flag = Flag::UnbackedCode(code);
        if !hook.flags.contains(&flag) {
            hook.flags.push(flag);
        }
        mark_inconsistent(hook, why);
    }
}

fn code_pairs<'a>(
    raw: &'a serde_json::Value,
    display: &str,
    reference: &str,
) -> Vec<(String, &'a serde_json::Value)> {
    let pair = |v: &'a serde_json::Value, d: &str, r: &str| {
        (v[d].as_str().unwrap_or("?").to_string(), &v[r])
    };
    match (display.split_once("/*/"), reference.split_once("/*/")) {
        (Some((array, d)), Some((_, r))) => raw
            .pointer(array)
            .and_then(|a| a.as_array())
            .into_iter()
            .flatten()
            .map(|e| pair(e, d, r))
            .collect(),
        _ => vec![pair(raw, display, reference)],
    }
}

/// The kernel points a tracepoint's static call at its only probe, or at its
/// iterator; anything else was patched in.
fn check_tracepoint_call(hook: &mut Hook) {
    let patched = hook
        .observations
        .iter()
        .filter(|o| o.source == TRACEPOINTS)
        .find(|o| o.raw["static_call_matches"].as_bool() == Some(false));
    if let Some(o) = patched {
        let why = format!(
            "tracepoint {}'s static call jumps to {}, but its {} probes need {}",
            o.raw["tracepoint"].as_str().unwrap_or("?"),
            o.raw["static_call"].as_str().unwrap_or("?"),
            o.raw["probes"].as_u64().unwrap_or(0),
            o.raw["static_call_expected"].as_str().unwrap_or("?"),
        );
        mark_inconsistent(hook, why);
    }
}

fn check_lsm_slots(hook: &mut Hook) {
    let mut why = Vec::new();
    for o in hook.observations.iter().filter(|o| o.source == LSM) {
        let lsm = o.raw["lsm"].as_str().unwrap_or("?");
        for s in o.raw["slots"].as_array().into_iter().flatten() {
            let at = format!(
                "{} slot {}",
                s["hook"].as_str().unwrap_or("?"),
                s["slot"].as_u64().unwrap_or(0)
            );
            let func = s["func"].as_str().unwrap_or("?");
            let call = s["static_call"].as_str().unwrap_or("nothing");
            if matches!(
                s["func_ref"]["backing"].as_str(),
                Some("kallsyms" | "module_list")
            ) && let Some(m) = s["func_ref"]["module"].as_str()
                && !GENERATED.contains(&m)
            {
                why.push(format!(
                    "{at}: {lsm} hook {func} is in module {m}, but LSMs are built in"
                ));
            }
            if s["static_call_matches"].as_bool() == Some(false) {
                why.push(match s["func"].as_str() {
                    Some(f) => {
                        format!("{at}: static call jumps to {call}, but {lsm} registered {f}")
                    }
                    None => format!(
                        "{at}: no LSM claims it, but it is {} and jumps to {call}",
                        if s["active"].as_bool() == Some(true) {
                            "active"
                        } else {
                            "inactive"
                        }
                    ),
                });
            }
            if s["head_matches"].as_bool() == Some(false) {
                why.push(format!(
                    "{at}: {lsm} entry {func} is on this hook's list but points at another"
                ));
            }
        }
    }
    for w in why {
        mark_inconsistent(hook, w);
    }
}

/// kprobes/list prints `kprobe_table` through a show function; the table read
/// from memory must hold the same probes of each type.
fn check_kprobe_memory(hook: &mut Hook, meta: &ScanMeta) {
    if !meta.ran_sources.contains(KPROBES_LIST) || !meta.ran_sources.contains(KPROBES_MEMORY) {
        return;
    }
    let count = |source: &str, kind: &str| {
        hook.observations
            .iter()
            .filter(|o| o.source == source)
            .filter(|o| o.raw.get("type").and_then(|v| v.as_str()) == Some(kind))
            .count()
    };
    let why: Vec<String> = ["kprobe", "kretprobe"]
        .into_iter()
        .filter_map(|kind| {
            let memory = count(KPROBES_MEMORY, kind);
            let listed = count(KPROBES_LIST, kind);
            (memory != listed)
                .then(|| format!("{memory} {kind} in kprobe_table, {listed} in kprobes/list"))
        })
        .collect();
    for w in why {
        mark_inconsistent(hook, w);
    }
}

fn check_nf_views(hook: &mut Hook, meta: &ScanMeta) {
    let slot = |o: &crate::model::Observation| {
        let dev = match o.raw["dev"].as_str() {
            Some(d) => format!(" dev {d}"),
            None => String::new(),
        };
        format!(
            "{}/{}{dev} in netns {}",
            o.raw["family"].as_str().unwrap_or("?"),
            o.raw["hook_name"].as_str().unwrap_or("?"),
            o.raw["netns"].as_u64().unwrap_or(0)
        )
    };
    let mut why = Vec::new();
    for o in hook.observations.iter().filter(|o| o.source == NF_MEMORY) {
        if o.raw["entry_matches_ops"].as_bool() == Some(false) {
            why.push(format!(
                "{}: the packet path calls {}, but the entry's nf_hook_ops registers {}",
                slot(o),
                o.raw["entry_hook"].as_str().unwrap_or("?"),
                o.raw["hook"].as_str().unwrap_or("?")
            ));
        }
    }
    if meta.ran_sources.contains(NFNETLINK) && meta.ran_sources.contains(NF_MEMORY) {
        let mut counts: std::collections::BTreeMap<String, (usize, usize)> = Default::default();
        for o in &hook.observations {
            match o.source.as_str() {
                NF_MEMORY if o.raw["nfnetlink_queried"].as_bool() == Some(true) => {
                    counts.entry(slot(o)).or_default().0 += 1
                }
                NFNETLINK => counts.entry(slot(o)).or_default().1 += 1,
                _ => {}
            }
        }
        for (at, (memory, netlink)) in counts {
            if memory != netlink {
                why.push(format!(
                    "{at}: {memory} in kernel memory, {netlink} via nfnetlink_hook"
                ));
            }
        }
    }
    for w in why {
        mark_inconsistent(hook, w);
    }
}

fn mark_unpatched(hook: &mut Hook, why: String) {
    if !hook.flags.iter().any(|f| matches!(f, Flag::Unpatched(_))) {
        hook.flags.push(Flag::Unpatched(why));
    }
}

/// A BPF tracing link on a kernel function runs only while ftrace patches a
/// direct call to its trampoline in.
fn check_trampoline(hook: &mut Hook, meta: &ScanMeta) {
    let listed = meta.ran_sources.contains(ENABLED_FUNCTIONS);
    let mut missing = Vec::new();
    for o in hook.observations.iter().filter(|o| o.source == LINK_IDR) {
        let raw = &o.raw;
        if raw.get("link_type_name").and_then(|t| t.as_str()) != Some("tracing") {
            continue;
        }
        let prog_id = raw.get("prog_id").and_then(|v| v.as_u64());
        if prog_id.is_some_and(|id| meta.progs_on_progs.contains(&id)) {
            continue;
        }
        let (Some(obj_id), Some(btf_id)) = (
            raw.get("target_obj_id").and_then(|v| v.as_u64()),
            raw.get("target_btf_id").and_then(|v| v.as_u64()),
        ) else {
            continue;
        };
        if btf_id == 0 {
            continue;
        }
        if meta.ftrace_enabled == Some(false) {
            mark_unpatched(hook, "ftrace_enabled=0".into());
            return;
        }
        let key = obj_id << 32 | 0x8000_0000 | btf_id;
        if listed && !meta.trampolines.contains(&key) {
            missing.push(format!("bpf_trampoline_{key}"));
        }
    }
    if !missing.is_empty() {
        mark_unpatched(
            hook,
            format!("{} not in enabled_functions", missing.join(", ")),
        );
    }
}

/// The LSM hooks this BPF link or program attaches to through the BPF LSM.
fn lsm_hooks_of(hook: &Hook, meta: &ScanMeta) -> Vec<String> {
    let mut out: Vec<String> = match hook.class {
        HookClass::BpfLink => hook
            .observations
            .iter()
            .filter(|o| o.source == LINK_IDR && is_lsm_link(&o.raw))
            .map(|o| {
                o.raw
                    .get("prog_id")
                    .and_then(|v| v.as_u64())
                    .and_then(|id| meta.lsm_progs.get(&id).cloned())
                    .unwrap_or_else(|| "?".into())
            })
            .collect(),
        HookClass::BpfProg => hook
            .observations
            .iter()
            .filter(|o| o.source == PROG_IDR)
            .filter_map(|o| o.raw.get("id")?.as_u64())
            .filter(|id| meta.lsm_linked.contains(id))
            .filter_map(|id| meta.lsm_progs.get(&id).cloned())
            .collect(),
        _ => Vec::new(),
    };
    out.sort();
    out.dedup();
    out
}

fn mark_unreachable(hook: &mut Hook, why: String) {
    if !hook.flags.iter().any(|f| matches!(f, Flag::Unreachable(_))) {
        hook.flags.push(Flag::Unreachable(why));
    }
}

/// A BPF LSM program is called only if the BPF LSM registered at boot and
/// holds a callable slot for its hook.
fn check_lsm_reachable(hook: &mut Hook, meta: &ScanMeta) {
    let lsm_hooks = lsm_hooks_of(hook, meta);
    if lsm_hooks.is_empty() {
        return;
    }
    if let Some(active) = &meta.active_lsms {
        if !active.iter().any(|m| m == "bpf") {
            mark_unreachable(
                hook,
                format!(
                    "the BPF LSM isn't active (active LSMs: {}), so security_{}() never calls bpf_lsm_{}",
                    active.join(","),
                    lsm_hooks[0],
                    lsm_hooks[0],
                ),
            );
            return;
        }
    }
    let Some(slots) = &meta.bpf_lsm_slots else {
        return;
    };
    let mut why = Vec::new();
    for h in lsm_hooks.iter().filter(|h| *h != "?") {
        match slots.get(h) {
            None => why.push(format!("the LSM hook tables hold no bpf entry for {h}")),
            Some(false) => why.push(format!("the bpf slot for {h} is switched off")),
            Some(true) => {}
        }
    }
    if !why.is_empty() {
        mark_unreachable(hook, why.join("; "));
    }
}

/// `lsm:bpf` slots in kernel memory while `/sys/kernel/security/lsm` doesn't
/// list `bpf`: one of the two views was changed.
fn check_bpf_lsm_views(hook: &mut Hook, meta: &ScanMeta) {
    if hook.kernel_ref != KernelRef::Other("lsm:bpf".into()) {
        return;
    }
    let Some(active) = &meta.active_lsms else {
        return;
    };
    if active.iter().any(|m| m == "bpf") || !hook.observations.iter().any(|o| o.source == LSM) {
        return;
    }
    mark_inconsistent(
        hook,
        format!(
            "bpf holds LSM hook slots in kernel memory, but /sys/kernel/security/lsm lists only {}",
            active.join(",")
        ),
    );
}

/// A kprobe runs only while kprobes are armed and, for an `[FTRACE]` probe,
/// while ftrace patches its function.
fn check_kprobe_armed(hook: &mut Hook, meta: &ScanMeta) {
    if meta.kprobes_enabled == Some(false) {
        mark_unpatched(hook, "kprobes/enabled=0".into());
        return;
    }
    let listed = meta.ran_sources.contains(ENABLED_FUNCTIONS);
    if !listed && meta.ftrace_enabled != Some(false) {
        return;
    }
    let is = |raw: &serde_json::Value, field: &str| {
        raw.get(field).and_then(|v| v.as_bool()) == Some(true)
    };
    let unpatched: Vec<&str> = hook
        .observations
        .iter()
        .filter(|o| o.source == KPROBES_LIST)
        .filter(|o| is(&o.raw, "ftrace") && !is(&o.raw, "disabled") && !is(&o.raw, "gone"))
        .filter_map(|o| o.raw.get("sym").and_then(|s| s.as_str()))
        .filter(|sym| meta.ftrace_enabled == Some(false) || !meta.ftrace_sites.contains(*sym))
        .collect();
    let Some(sym) = unpatched.first() else {
        return;
    };
    let why = if meta.ftrace_enabled == Some(false) {
        "ftrace_enabled=0".to_string()
    } else {
        format!(
            "{} [FTRACE] kprobe(s) on {sym}, but enabled_functions doesn't list it",
            unpatched.len()
        )
    };
    mark_unpatched(hook, why);
}

fn check_kprobe_table(hook: &mut Hook, meta: &ScanMeta) {
    if !meta.ran_sources.contains(DYNAMIC_EVENTS) || !meta.ran_sources.contains(KPROBES_LIST) {
        return;
    }
    let count = |source: &str, field: &str, kind: &str| {
        hook.observations
            .iter()
            .filter(|o| o.source == source)
            .filter(|o| o.raw.get(field).and_then(|v| v.as_str()) == Some(kind))
            .filter(|o| o.raw.get("module").is_none_or(|m| m.is_null()))
            .count()
    };
    let missing: Vec<String> = ["kprobe", "kretprobe"]
        .into_iter()
        .filter_map(|kind| {
            let traced = count(DYNAMIC_EVENTS, "kind", kind);
            let registered = count(KPROBES_LIST, "type", kind);
            (traced > registered)
                .then(|| format!("{traced} {kind} in dynamic_events, {registered} in kprobes/list"))
        })
        .collect();
    for why in missing {
        mark_inconsistent(hook, why);
    }
}

/// What each group C source shows a BPF program or link through, for the
/// visibility check's message.
const BPF_HOLDERS: &[(&str, &str)] = &[
    ("proc_bpf_fdinfo", "a process fd"),
    ("proc_perf_events", "a perf event"),
    ("bpf_cgroup_attach", "a cgroup attachment"),
    ("bpffs_pins", "a bpffs pin"),
    ("proc_bpf_map_holders", "a process holding its map"),
];

fn check_bpf_visibility(hook: &mut Hook, meta: &ScanMeta) {
    // A program a cgroup lists by id that the kernel can't find by that id
    // (`bpf_cgroup_attach`, asked twice): attached, but out of the IDR.
    if let KernelRef::Other(r) = &hook.kernel_ref {
        if r.starts_with("bpf_prog_id:") {
            let lost: Vec<String> = hook
                .observations
                .iter()
                .filter(|o| o.raw["id_lookup"] == "ENOENT")
                .filter_map(|o| {
                    Some(format!(
                        "{} {}",
                        o.raw["attach_type_name"].as_str()?,
                        o.raw["cgroup"].as_str()?
                    ))
                })
                .collect();
            if !lost.is_empty() {
                let id = &r["bpf_prog_id:".len()..];
                mark_inconsistent(
                    hook,
                    format!(
                        "attached to {} as program {id}, but the bpf prog IDR has no program {id}",
                        lost.join(", ")
                    ),
                );
            }
            return;
        }
    }

    let groups: HashSet<SourceGroup> = hook.observations.iter().map(|o| o.group).collect();

    let has_a = groups.contains(&SourceGroup::A);
    let has_b = groups.contains(&SourceGroup::B);

    // Group B ran and produced at least one result (JIT on, kallsyms readable).
    let b_has_data = meta.groups_with_obs.contains(&SourceGroup::B);

    // B-not-A / C-not-A: in kallsyms, or held by a process, a cgroup or a
    // pin, but not in the IDR the kernel enumerates. The IDR walk is
    // authoritative, so an object it misses that these sources still show
    // was hidden from it.
    // The link IDR has its own walk, which kernels before 5.8 don't have.
    let idr_ran = meta.ran_groups.contains(&SourceGroup::A)
        && (hook.class != HookClass::BpfLink || meta.ran_sources.contains("bpf_link_idr"));
    if !has_a && idr_ran {
        let mut seen = Vec::new();
        if has_b {
            seen.push("kallsyms");
        }
        for o in hook.observations.iter().filter(|o| o.group == SourceGroup::C) {
            let what = BPF_HOLDERS
                .iter()
                .find(|(source, _)| *source == o.source)
                .map_or(o.source.as_str(), |(_, what)| what);
            if !seen.contains(&what) {
                seen.push(what);
            }
        }
        if !seen.is_empty() {
            let idr = if hook.class == HookClass::BpfLink {
                "bpf link IDR"
            } else {
                "bpf prog IDR"
            };
            mark_inconsistent(hook, format!("in {} but not the {idr}", seen.join(" and ")));
            return;
        }
    }

    // A-not-B: visible in IDR but absent from kallsyms when JIT is known to be on.
    // This is suspicious but has benign causes (symbol eviction, map progs, etc.).
    // We set a weaker flag rather than Inconsistent.
    let _ = (has_a, has_b, b_has_data); // used in future milestone
}

/// A cgroup program that runs for none of the processes its attachments
/// cover is `Unreachable`; one replaced by an override below for some of
/// them is `Shadowed` (`bpf_cgroup_attach`'s `processes_below`, `runs_for`,
/// `shadowed_in`, `replaced_by`).
fn check_cgroup_reach(hook: &mut Hook) {
    let atts: Vec<&serde_json::Value> = hook
        .observations
        .iter()
        .filter(|o| o.source == "bpf_cgroup_attach")
        .map(|o| &o.raw)
        .filter(|r| r.get("processes_below").is_some())
        .collect();
    if atts.is_empty() {
        return;
    }
    let mut flags = Vec::new();
    if atts.iter().all(|r| r["processes_below"] == 0) {
        let cgroups: Vec<&str> = atts.iter().filter_map(|r| r["cgroup"].as_str()).collect();
        flags.push(Flag::Unreachable(format!(
            "no process is in {} or below",
            cgroups.join(", ")
        )));
    }
    for r in atts {
        let Some(shadowed) = r["shadowed_in"].as_array().filter(|s| !s.is_empty()) else {
            continue;
        };
        let in_: Vec<&str> = shadowed.iter().filter_map(|s| s.as_str()).collect();
        let by: Vec<String> = r["replaced_by"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|i| i.as_u64())
            .map(|i| i.to_string())
            .collect();
        let instead = if by.is_empty() {
            "nothing runs there".to_string()
        } else {
            format!("program {} runs there instead", by.join(", "))
        };
        flags.push(Flag::Shadowed(format!(
            "{} {}: for the processes in {}, {instead}",
            r["attach_type_name"].as_str().unwrap_or("?"),
            r["cgroup"].as_str().unwrap_or("?"),
            in_.join(", "),
        )));
    }
    for f in flags {
        if !hook.flags.contains(&f) {
            hook.flags.push(f);
        }
    }
}

const UPROBES_MEMORY: &str = "kmem_uprobes";

/// uprobe_multi links in the link IDR, for [`check_uprobe_multi_hidden`];
/// `None` unless the link IDR walk ran.
pub fn uprobe_multi_links<'a>(
    hooks: impl IntoIterator<Item = &'a Hook>,
    ran_sources: &HashSet<String>,
) -> Option<usize> {
    ran_sources.contains("bpf_link_idr").then(|| {
        hooks
            .into_iter()
            .filter(|h| h.class == HookClass::BpfLink)
            .filter(|h| {
                h.observations
                    .iter()
                    .any(|o| o.source == "bpf_link_idr" && o.raw["link_type_name"] == "uprobe_multi")
            })
            .count()
    })
}

/// The file and function a uprobe is on, and what a probe there sees
/// (`tls_plaintext`, `authentication`, `shell_input`), from whichever
/// view could name them.
fn note_uprobe_target(hook: &mut Hook) {
    let first = |key: &str| {
        hook.observations
            .iter()
            .find_map(|o| o.raw.get(key).filter(|v| !v.is_null()).cloned())
    };
    for key in ["path", "symbol", "capability"] {
        if let Some(v) = first(key) {
            hook.props.insert(key.into(), v);
        }
    }
    if !hook.props.contains_key("path") {
        // A perf event names its uprobe's file `name`
        if let Some(t) = first("name") {
            hook.props.insert("path".into(), t);
        }
    }
}

/// A uprobe nothing can hit: its file was deleted or renamed over, so no
/// process can map it again, and no process still has it mapped. Package
/// upgrades do this to every probe on the library they replace.
fn check_uprobe_reachable(hook: &mut Hook, meta: &ScanMeta) {
    let kmem: Vec<&serde_json::Value> = hook
        .observations
        .iter()
        .filter(|o| o.source == UPROBES_MEMORY)
        .map(|o| &o.raw)
        .collect();
    let why = if let Some(raw) = kmem.first() {
        if raw["nlink"] != 0 || raw["mapped"] != false {
            return;
        }
        "the probed file was deleted or replaced, and no process still maps it".to_string()
    } else if meta.ran_sources.contains(UPROBES_MEMORY) {
        // Seen only by a view that names the file by path: the kernel's
        // table has no uprobe on the file at that path now
        let path = hook.props.get("path").and_then(|p| p.as_str()).unwrap_or("?");
        let path = path.trim_end_matches(" (deleted)").to_string();
        if hook.observations.iter().any(|o| o.raw["deleted"] == true) {
            format!("the probed file {path} was deleted or replaced")
        } else if matches!(&hook.kernel_ref, KernelRef::Other(k) if k.starts_with("uprobe:inode "))
            && hook.observations.iter().any(|o| o.source == "proc_perf_events")
        {
            format!("no uprobe is on the file now at {path}: it was replaced after the probe was made")
        } else {
            return;
        }
    } else {
        return;
    };
    let flag = Flag::Unreachable(why);
    if !hook.flags.contains(&flag) {
        hook.flags.push(flag);
    }
}

/// A uprobe_multi link's consumer in the kernel's table of uprobes, with no
/// uprobe_multi link in the link IDR: the link was taken out of the IDR.
fn check_uprobe_multi_hidden(hook: &mut Hook, meta: &ScanMeta) {
    if meta.uprobe_multi_links != Some(0) {
        return;
    }
    let multi = hook
        .observations
        .iter()
        .filter(|o| o.source == UPROBES_MEMORY)
        .filter_map(|o| o.raw["consumers"].as_array())
        .flatten()
        .any(|c| c["kind"] == "bpf_uprobe_multi");
    if multi {
        mark_inconsistent(
            hook,
            "a uprobe_multi link's handler is on this uprobe, but the link IDR has no uprobe_multi link".into(),
        );
    }
}

fn check_not_firing(hook: &mut Hook) {
    if hook.class != HookClass::BpfProg {
        return;
    }
    let Some(obs) = hook.observations.iter().find(|o| o.group == SourceGroup::A) else {
        return;
    };
    if obs.raw.get("stats_enabled").and_then(|v| v.as_bool()) != Some(true) {
        return;
    }
    // Both counters must be explicitly zero (not just absent).
    let run_cnt_zero = obs.raw.get("run_cnt").and_then(|v| v.as_u64()) == Some(0);
    let run_time_zero = obs.raw.get("run_time_ns").and_then(|v| v.as_u64()) == Some(0);
    if run_cnt_zero && run_time_zero && !hook.flags.contains(&Flag::NotFiring) {
        hook.flags.push(Flag::NotFiring);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HookClass, KernelRef, Observation, Verdict};

    const UNCLAIMED_LSM: &str = "unclaimed";
    use serde_json::json;
    use std::collections::BTreeMap;

    fn meta(ran: &[SourceGroup], with_obs: &[SourceGroup]) -> ScanMeta {
        ScanMeta {
            ran_groups: ran.iter().copied().collect(),
            groups_with_obs: with_obs.iter().copied().collect(),
            ran_sources: [
                DYNAMIC_EVENTS,
                KPROBES_LIST,
                ENABLED_FUNCTIONS,
                FTRACE_OPS,
                NFNETLINK,
                NF_MEMORY,
            ]
            .iter()
            .chain(MODULE_VIEWS)
            .chain(LIVEPATCH_VIEWS)
            .map(|s| s.to_string())
            .collect(),
            ftrace_patches_all: false,
            ftrace_sites: HashSet::new(),
            trampolines: HashSet::new(),
            progs_on_progs: HashSet::new(),
            ftrace_enabled: None,
            kprobes_enabled: None,
            rereads: HashMap::new(),
            active_lsms: None,
            bpf_lsm_slots: None,
            lsm_progs: HashMap::new(),
            lsm_linked: HashSet::new(),
            uprobe_multi_links: None,
        }
    }

    fn kprobe_hook(obs: &[(&str, serde_json::Value)]) -> crate::model::Hook {
        let mut h = hook_with_groups(&[]);
        h.class = HookClass::Kprobe;
        h.kernel_ref = KernelRef::Function("do_unlinkat".into());
        h.observations = obs
            .iter()
            .map(|(source, raw)| Observation {
                source: source.to_string(),
                group: SourceGroup::Other,
                raw: raw.clone(),
            })
            .collect();
        h
    }

    fn traced(kind: &str) -> (&'static str, serde_json::Value) {
        (DYNAMIC_EVENTS, json!({"kind": kind, "module": null}))
    }

    fn registered(kind: &str) -> (&'static str, serde_json::Value) {
        (KPROBES_LIST, json!({"type": kind, "module": null}))
    }

    fn hook_of(class: HookClass, obs: &[(&str, serde_json::Value)]) -> crate::model::Hook {
        let mut h = kprobe_hook(obs);
        h.class = class;
        h
    }

    fn all_meta() -> ScanMeta {
        meta(&[SourceGroup::Other], &[SourceGroup::Other])
    }

    #[test]
    fn module_in_every_view_is_consistent() {
        let obs: Vec<_> = MODULE_VIEWS.iter().map(|v| (*v, json!({}))).collect();
        let mut h = hook_of(HookClass::KernelModule, &obs);
        check_hook(&mut h, &all_meta());
        assert_eq!(h.verdict, Verdict::Unexplained);
    }

    #[test]
    fn module_unlinked_from_list_is_inconsistent() {
        let mut h = hook_of(
            HookClass::KernelModule,
            &[("kmem_mod_tree", json!({})), ("sys_module", json!({}))],
        );
        check_hook(&mut h, &all_meta());
        assert_eq!(h.verdict, Verdict::Inconsistent);
        assert_eq!(
            h.props["inconsistency"],
            "module seen by kmem_mod_tree, sys_module but missing from proc_modules, kmem_module_list"
        );
    }

    #[test]
    fn module_views_that_did_not_run_are_not_missing() {
        let mut h = hook_of(HookClass::KernelModule, &[("proc_modules", json!({}))]);
        let mut m = all_meta();
        for v in &MODULE_VIEWS[1..] {
            m.ran_sources.remove(*v);
        }
        check_hook(&mut h, &m);
        assert_eq!(h.verdict, Verdict::Unexplained);
    }

    fn ops(
        enabled: bool,
        backing: &str,
        module: Option<&str>,
    ) -> (&'static str, serde_json::Value) {
        (
            FTRACE_OPS,
            json!({
                "callback": "cb",
                "enabled": enabled,
                "filter": "list",
                "callback_ref": {"backing": backing, "module": module},
            }),
        )
    }

    #[test]
    fn patched_function_with_its_ops_is_consistent() {
        let mut h = hook_of(
            HookClass::Ftrace,
            &[(ENABLED_FUNCTIONS, json!({})), ops(true, "kallsyms", None)],
        );
        check_hook(&mut h, &all_meta());
        assert_eq!(h.verdict, Verdict::Unexplained);
        assert!(h.flags.is_empty());
    }

    #[test]
    fn patched_function_without_ops_is_inconsistent() {
        let mut h = hook_of(HookClass::Ftrace, &[(ENABLED_FUNCTIONS, json!({}))]);
        check_hook(&mut h, &all_meta());
        assert_eq!(h.verdict, Verdict::Inconsistent);
    }

    #[test]
    fn enabled_ops_hidden_from_enabled_functions_is_inconsistent() {
        let mut h = hook_of(HookClass::Ftrace, &[ops(true, "kallsyms", None)]);
        check_hook(&mut h, &all_meta());
        assert_eq!(h.verdict, Verdict::Inconsistent);

        // A disabled ops patches nothing yet.
        let mut h = hook_of(HookClass::Ftrace, &[ops(false, "kallsyms", None)]);
        check_hook(&mut h, &all_meta());
        assert_eq!(h.verdict, Verdict::Unexplained);
    }

    #[test]
    fn trace_all_ops_suspends_site_check() {
        let mut h = hook_of(HookClass::Ftrace, &[(ENABLED_FUNCTIONS, json!({}))]);
        let mut m = all_meta();
        m.ftrace_patches_all = true;
        check_hook(&mut h, &m);
        assert_eq!(h.verdict, Verdict::Unexplained);
    }

    #[test]
    fn callback_in_hidden_module_is_flagged() {
        let mut h = hook_of(
            HookClass::Ftrace,
            &[
                (ENABLED_FUNCTIONS, json!({})),
                ops(true, "module_memory_only", Some("hgn_hide")),
            ],
        );
        check_hook(&mut h, &all_meta());
        assert_eq!(h.verdict, Verdict::Inconsistent);
        assert_eq!(h.flags, vec![Flag::UnbackedCode("cb".into())]);
        assert!(
            h.props["inconsistency"]
                .as_str()
                .unwrap()
                .contains("module hgn_hide")
        );
    }

    fn nf(source: &str, netns: u64, queried: Option<bool>) -> (String, serde_json::Value) {
        (
            source.to_string(),
            json!({
                "netns": netns, "family": "ipv4", "hook_name": "local_in",
                "hook": "hgn_nf [hgn]", "entry_hook": "hgn_nf [hgn]",
                "hook_ref": {"backing": "kallsyms", "module": "hgn"},
                "entry_hook_ref": {"backing": "kallsyms", "module": "hgn"},
                "entry_matches_ops": true, "nfnetlink_queried": queried,
            }),
        )
    }

    fn nf_hook(obs: &[(String, serde_json::Value)]) -> crate::model::Hook {
        let obs: Vec<(&str, serde_json::Value)> =
            obs.iter().map(|(s, r)| (s.as_str(), r.clone())).collect();
        hook_of(HookClass::Netfilter, &obs)
    }

    #[test]
    fn netfilter_views_agree() {
        let mut h = nf_hook(&[nf(NF_MEMORY, 1, Some(true)), nf(NFNETLINK, 1, None)]);
        check_hook(&mut h, &meta(&[], &[]));
        assert_ne!(h.verdict, Verdict::Inconsistent, "{:?}", h.props);
    }

    #[test]
    fn netfilter_entry_missing_from_netlink_is_inconsistent() {
        let mut h = nf_hook(&[
            nf(NF_MEMORY, 1, Some(true)),
            nf(NF_MEMORY, 1, Some(true)),
            nf(NFNETLINK, 1, None),
        ]);
        check_hook(&mut h, &meta(&[], &[]));
        assert_eq!(h.verdict, Verdict::Inconsistent);
        assert!(
            h.props["inconsistency"]
                .as_str()
                .unwrap()
                .contains("2 in kernel memory, 1")
        );

        // Seen only through netlink: the memory walk missed it.
        let mut h = nf_hook(&[nf(NFNETLINK, 1, None)]);
        check_hook(&mut h, &meta(&[], &[]));
        assert_eq!(h.verdict, Verdict::Inconsistent);
    }

    #[test]
    fn netfilter_namespace_netlink_never_queried_is_not_compared() {
        let mut h = nf_hook(&[
            nf(NF_MEMORY, 9, Some(false)),
            nf(NFNETLINK, 1, None),
            nf(NF_MEMORY, 1, Some(true)),
        ]);
        check_hook(&mut h, &meta(&[], &[]));
        assert_ne!(h.verdict, Verdict::Inconsistent, "{:?}", h.props);
        // Without nfnetlink there is nothing to compare against.
        let mut h = nf_hook(&[nf(NF_MEMORY, 1, None)]);
        let mut m = meta(&[], &[]);
        m.ran_sources.remove(NFNETLINK);
        check_hook(&mut h, &m);
        assert_ne!(h.verdict, Verdict::Inconsistent);
    }

    #[test]
    fn netdev_hooks_are_counted_per_device() {
        let dev = |source: &str, d: &str| {
            let (s, mut raw) = nf(source, 1, Some(true));
            raw["family"] = json!("netdev");
            raw["hook_name"] = json!("ingress");
            raw["dev"] = json!(d);
            (s, raw)
        };
        let mut h = nf_hook(&[
            dev(NF_MEMORY, "eth0"),
            dev(NFNETLINK, "eth0"),
            dev(NF_MEMORY, "lo"),
        ]);
        check_hook(&mut h, &meta(&[], &[]));
        assert_eq!(h.verdict, Verdict::Inconsistent);
        assert_eq!(
            h.props["inconsistency"],
            "netdev/ingress dev lo in netns 1: 1 in kernel memory, 0 via nfnetlink_hook"
        );
    }

    #[test]
    fn netfilter_entry_patched_in_place_is_inconsistent() {
        let (src, mut raw) = nf(NF_MEMORY, 1, None);
        raw["entry_matches_ops"] = json!(false);
        raw["entry_hook"] = json!("0xffffffffc0de0000");
        raw["entry_hook_ref"] = json!({"backing": "none", "module": null});
        let mut h = nf_hook(&[(src, raw)]);
        let mut m = meta(&[], &[]);
        m.ran_sources.remove(NFNETLINK);
        check_hook(&mut h, &m);
        assert_eq!(h.verdict, Verdict::Inconsistent);
        let why = h.props["inconsistency"].as_str().unwrap();
        assert!(
            why.contains("packet path calls 0xffffffffc0de0000"),
            "{why}"
        );
        assert!(
            h.flags
                .contains(&Flag::UnbackedCode("0xffffffffc0de0000".into()))
        );
    }

    fn entry(
        target: &str,
        module: Option<&str>,
        backing: &str,
    ) -> (&'static str, serde_json::Value) {
        (
            TEXT_ENTRIES,
            json!({
                "function": "do_unlinkat", "offset": 0, "instruction": "jmp",
                "target": target,
                "target_ref": {"addr": "0xffffffffc0de0000", "symbol": null,
                               "module": module, "backing": backing},
            }),
        )
    }

    #[test]
    fn entry_into_a_module_ftrace_does_not_list_is_inconsistent() {
        let mut h = hook_of(
            HookClass::InlineHook,
            &[entry("hook_fn [evil]", Some("evil"), "kallsyms")],
        );
        check_hook(&mut h, &all_meta());
        assert_eq!(h.verdict, Verdict::Inconsistent);
        let why = h.props["inconsistency"].as_str().unwrap();
        assert!(
            why.contains("do_unlinkat+0x0 is a jmp to hook_fn [evil]"),
            "{why}"
        );
        assert!(h.flags.is_empty());
    }

    #[test]
    fn entry_ftrace_lists_is_a_direct_call() {
        let mut h = hook_of(
            HookClass::InlineHook,
            &[entry("my_tramp [direct]", Some("direct"), "kallsyms")],
        );
        let mut m = all_meta();
        m.ftrace_sites.insert("do_unlinkat".into());
        check_hook(&mut h, &m);
        assert_ne!(h.verdict, Verdict::Inconsistent);
    }

    #[test]
    fn entry_check_needs_enabled_functions() {
        let mut h = hook_of(
            HookClass::InlineHook,
            &[entry("hook_fn [evil]", Some("evil"), "kallsyms")],
        );
        let mut m = all_meta();
        m.ran_sources.remove(ENABLED_FUNCTIONS);
        check_hook(&mut h, &m);
        assert_ne!(h.verdict, Verdict::Inconsistent);
    }

    #[test]
    fn entry_into_unbacked_memory_is_flagged_even_without_ftrace_view() {
        let mut h = hook_of(
            HookClass::InlineHook,
            &[entry("0xffffffffc0de0000", None, "none")],
        );
        let mut m = all_meta();
        m.ran_sources.remove(ENABLED_FUNCTIONS);
        check_hook(&mut h, &m);
        assert_eq!(h.verdict, Verdict::Inconsistent);
        assert!(
            h.flags
                .contains(&Flag::UnbackedCode("0xffffffffc0de0000".into()))
        );
    }

    fn with_kprobe_memory() -> ScanMeta {
        let mut m = meta(&[], &[]);
        m.ran_sources.insert(KPROBES_MEMORY.into());
        m
    }

    #[test]
    fn kprobe_table_and_list_must_agree() {
        let mem = |kind: &str| {
            (
                KPROBES_MEMORY,
                json!({"type": kind, "pre_handler_ref": {"backing": "kallsyms"}}),
            )
        };
        let mut h = hook_of(HookClass::Kprobe, &[mem("kprobe"), registered("kprobe")]);
        check_hook(&mut h, &with_kprobe_memory());
        assert_ne!(h.verdict, Verdict::Inconsistent, "{:?}", h.props);

        // In the table, missing from the list a show function printed.
        let mut h = hook_of(
            HookClass::Kprobe,
            &[mem("kprobe"), mem("kretprobe"), registered("kprobe")],
        );
        check_hook(&mut h, &with_kprobe_memory());
        assert_eq!(h.verdict, Verdict::Inconsistent);
        assert_eq!(
            h.props["inconsistency"],
            "1 kretprobe in kprobe_table, 0 in kprobes/list"
        );
    }

    #[test]
    fn kprobe_handler_in_hidden_module_is_flagged() {
        let raw = json!({
            "type": "kprobe",
            "pre_handler": "hgn_pre [hgn_hook]",
            "pre_handler_ref": {"backing": "module_memory_only", "module": "hgn_hook"},
        });
        let mut h = hook_of(
            HookClass::Kprobe,
            &[(KPROBES_MEMORY, raw), registered("kprobe")],
        );
        check_hook(&mut h, &with_kprobe_memory());
        assert_eq!(h.verdict, Verdict::Inconsistent);
        assert!(
            h.flags
                .contains(&Flag::UnbackedCode("hgn_pre [hgn_hook]".into()))
        );
    }

    #[test]
    fn livepatch_hidden_from_sysfs_is_inconsistent() {
        let funcs = json!({"funcs": [{"new_func": "lp [hgn_lp]", "new_func_ref": {"backing": "kallsyms", "module": "hgn_lp"}}]});
        let mut h = hook_of(
            HookClass::Livepatch,
            &[
                ("kmem_livepatch", funcs.clone()),
                ("sys_livepatch", json!({})),
            ],
        );
        check_hook(&mut h, &meta(&[], &[]));
        assert_ne!(h.verdict, Verdict::Inconsistent, "{:?}", h.props);

        let mut h = hook_of(HookClass::Livepatch, &[("kmem_livepatch", funcs)]);
        check_hook(&mut h, &meta(&[], &[]));
        assert_eq!(h.verdict, Verdict::Inconsistent);
        assert_eq!(
            h.props["inconsistency"],
            "livepatch seen by kmem_livepatch but missing from sys_livepatch"
        );
    }

    #[test]
    fn livepatch_function_without_symbol_is_flagged() {
        let raw = json!({"funcs": [
            {"new_func": "lp [hgn_lp]", "new_func_ref": {"backing": "kallsyms", "module": "hgn_lp"}},
            {"new_func": "0xffffffffc0de0000", "new_func_ref": {"backing": "none", "module": null}},
        ]});
        let mut h = hook_of(
            HookClass::Livepatch,
            &[("kmem_livepatch", raw), ("sys_livepatch", json!({}))],
        );
        check_hook(&mut h, &meta(&[], &[]));
        assert_eq!(h.verdict, Verdict::Inconsistent);
        assert_eq!(
            h.flags,
            vec![Flag::UnbackedCode("0xffffffffc0de0000".into())]
        );
    }

    fn tp(matches: bool, call_backing: &str) -> (&'static str, serde_json::Value) {
        (
            TRACEPOINTS,
            json!({
                "tracepoint": "sched_process_fork", "probes": 1,
                "probe": "hgn_tp [hgn_hook]",
                "probe_ref": {"backing": "kallsyms", "module": "hgn_hook"},
                "static_call": "hgn_hijack [hgn_hook]",
                "static_call_ref": {"backing": call_backing, "module": "hgn_hook"},
                "static_call_expected": "hgn_tp [hgn_hook]",
                "static_call_matches": matches,
            }),
        )
    }

    #[test]
    fn tracepoint_static_call_must_match_its_probes() {
        let mut h = hook_of(HookClass::Tracepoint, &[tp(true, "kallsyms")]);
        check_hook(&mut h, &meta(&[], &[]));
        assert_ne!(h.verdict, Verdict::Inconsistent, "{:?}", h.props);

        let mut h = hook_of(HookClass::Tracepoint, &[tp(false, "kallsyms")]);
        check_hook(&mut h, &meta(&[], &[]));
        assert_eq!(h.verdict, Verdict::Inconsistent);
        assert_eq!(
            h.props["inconsistency"],
            "tracepoint sched_process_fork's static call jumps to hgn_hijack [hgn_hook], \
             but its 1 probes need hgn_tp [hgn_hook]"
        );
    }

    #[test]
    fn tracepoint_code_in_hidden_module_is_flagged() {
        let mut h = hook_of(HookClass::Tracepoint, &[tp(false, "module_memory_only")]);
        check_hook(&mut h, &meta(&[], &[]));
        assert_eq!(h.verdict, Verdict::Inconsistent);
        assert_eq!(
            h.flags,
            vec![Flag::UnbackedCode("hgn_hijack [hgn_hook]".into())]
        );
    }

    fn lsm(lsm: &str, slots: serde_json::Value) -> crate::model::Hook {
        hook_of(
            HookClass::Lsm,
            &[(LSM, json!({"lsm": lsm, "slots": slots}))],
        )
    }

    #[test]
    fn lsm_hooks_built_in_and_matching_are_consistent() {
        let mut h = lsm(
            "selinux",
            json!([{"hook": "file_open", "slot": 0, "func": "selinux_file_open",
                    "func_ref": {"backing": "kallsyms", "module": null},
                    "active": true, "static_call_matches": true}]),
        );
        check_hook(&mut h, &meta(&[], &[]));
        assert_ne!(h.verdict, Verdict::Inconsistent, "{:?}", h.props);
    }

    #[test]
    fn lsm_unclaimed_slot_patched_to_module_is_inconsistent() {
        let mut h = lsm(
            UNCLAIMED_LSM,
            json!([{"hook": "file_open", "slot": 3, "func": null, "func_ref": null,
                    "active": true, "static_call_matches": false,
                    "static_call": "hgn_lsm_file_open [hgn_hook]",
                    "static_call_ref": {"backing": "module_memory_only", "module": "hgn_hook"}}]),
        );
        check_hook(&mut h, &meta(&[], &[]));
        assert_eq!(h.verdict, Verdict::Inconsistent);
        let why = h.props["inconsistency"].as_str().unwrap();
        assert!(
            why.starts_with("file_open slot 3: no LSM claims it, but it is active and jumps to hgn_lsm_file_open [hgn_hook]"),
            "{why}"
        );
        assert_eq!(
            h.flags,
            vec![Flag::UnbackedCode("hgn_lsm_file_open [hgn_hook]".into())]
        );
    }

    #[test]
    fn lsm_hook_in_module_or_on_wrong_list_is_inconsistent() {
        let mut h = lsm(
            "apparmor",
            json!([{"hook": "file_open", "slot": 1, "func": "evil [rk]",
                    "func_ref": {"backing": "kallsyms", "module": "rk"},
                    "head_matches": false}]),
        );
        check_hook(&mut h, &meta(&[], &[]));
        assert_eq!(
            h.props["inconsistency"],
            "file_open slot 1: apparmor hook evil [rk] is in module rk, but LSMs are built in; \
             file_open slot 1: apparmor entry evil [rk] is on this hook's list but points at another"
        );
    }

    #[test]
    fn notifier_callback_in_hidden_module_is_flagged() {
        let cb = |backing: &str| {
            json!({"chain": "keyboard_notifier_list", "callbacks": [
                {"func": "hgn_kbd [hgn_hook]", "func_ref": {"backing": backing, "module": "hgn_hook"}},
            ]})
        };
        let mut h = hook_of(HookClass::Notifier, &[(NOTIFIERS, cb("kallsyms"))]);
        check_hook(&mut h, &meta(&[], &[]));
        assert_ne!(h.verdict, Verdict::Inconsistent);

        let mut h = hook_of(
            HookClass::Notifier,
            &[(NOTIFIERS, cb("module_memory_only"))],
        );
        check_hook(&mut h, &meta(&[], &[]));
        assert_eq!(h.verdict, Verdict::Inconsistent);
        assert_eq!(
            h.flags,
            vec![Flag::UnbackedCode("hgn_kbd [hgn_hook]".into())]
        );
    }

    fn netdev_notifier(backing: &str) -> crate::model::Hook {
        hook_of(
            HookClass::Notifier,
            &[(
                NOTIFIERS,
                json!({"chain": "netdev_chain", "callbacks": [
                    {"func": "0xffffffffc0801040 [br_netfilter]",
                     "func_ref": {"backing": backing, "module": "br_netfilter"}},
                ]}),
            )],
        )
    }

    #[test]
    fn code_in_listed_module_without_symbols_is_backed() {
        // WSL2's modules have stripped symbol tables: kallsyms names none of
        // br_netfilter's static functions, but the module list links it.
        let mut h = netdev_notifier("module_list");
        check_hook(&mut h, &meta(&[], &[]));
        assert_ne!(h.verdict, Verdict::Inconsistent, "{:?}", h.props);
        assert!(h.flags.is_empty(), "{:?}", h.flags);
        assert!(!h.props.contains_key("inconsistency"));
    }

    #[test]
    fn code_in_module_off_the_list_is_unbacked() {
        // The same pointer in a module of the same name that memory has and
        // the module list doesn't.
        let mut h = netdev_notifier("module_memory_only");
        check_hook(&mut h, &meta(&[], &[]));
        assert_eq!(h.verdict, Verdict::Inconsistent);
        assert_eq!(
            h.flags,
            vec![Flag::UnbackedCode(
                "0xffffffffc0801040 [br_netfilter]".into()
            )]
        );
        assert_eq!(
            h.props["inconsistency"],
            "notifier callback 0xffffffffc0801040 [br_netfilter] lies in module br_netfilter, \
             which is in kernel memory but not on the module list"
        );
    }

    #[test]
    fn lsm_hook_in_listed_module_without_symbols_is_still_not_built_in() {
        let mut h = lsm(
            "apparmor",
            json!([{"hook": "file_open", "slot": 1, "func": "0xffffffffc0801040 [rk]",
                    "func_ref": {"backing": "module_list", "module": "rk"}}]),
        );
        check_hook(&mut h, &meta(&[], &[]));
        assert_eq!(
            h.props["inconsistency"],
            "file_open slot 1: apparmor hook 0xffffffffc0801040 [rk] is in module rk, but LSMs are built in"
        );
    }

    #[test]
    fn ftrace_patches_all_needs_enabled_all_filter() {
        let all = hook_of(
            HookClass::Ftrace,
            &[(FTRACE_OPS, json!({"filter": "all", "enabled": true}))],
        );
        let off = hook_of(
            HookClass::Ftrace,
            &[(FTRACE_OPS, json!({"filter": "all", "enabled": false}))],
        );
        assert!(ftrace_patches_all([&all]));
        assert!(!ftrace_patches_all([&off]));
    }

    #[test]
    fn trace_kprobe_in_kprobe_table_is_consistent() {
        // A BPF perf kprobe on the same function adds a table entry with no trace event.
        let mut h = kprobe_hook(&[traced("kprobe"), registered("kprobe"), registered("kprobe")]);
        check_hook(&mut h, &meta(&[SourceGroup::Other], &[SourceGroup::Other]));
        assert_eq!(h.verdict, Verdict::Unexplained);
        assert!(!h.props.contains_key("inconsistency"));
    }

    #[test]
    fn trace_kprobe_missing_from_kprobe_table_is_inconsistent() {
        let mut h = kprobe_hook(&[traced("kprobe"), traced("kretprobe"), registered("kprobe")]);
        check_hook(&mut h, &meta(&[SourceGroup::Other], &[SourceGroup::Other]));
        assert_eq!(h.verdict, Verdict::Inconsistent);
        assert_eq!(
            h.props["inconsistency"],
            "1 kretprobe in dynamic_events, 0 in kprobes/list"
        );
    }

    #[test]
    fn kprobe_check_needs_both_sources() {
        let mut h = kprobe_hook(&[traced("kprobe")]);
        let mut m = meta(&[SourceGroup::Other], &[SourceGroup::Other]);
        m.ran_sources.remove(KPROBES_LIST);
        check_hook(&mut h, &m);
        assert_eq!(h.verdict, Verdict::Unexplained);
    }

    #[test]
    fn module_kprobe_and_fprobe_are_not_checked() {
        let mut h = kprobe_hook(&[
            (
                DYNAMIC_EVENTS,
                json!({"kind": "kprobe", "module": "nf_tables"}),
            ),
            (DYNAMIC_EVENTS, json!({"kind": "fprobe", "module": null})),
        ]);
        check_hook(&mut h, &meta(&[SourceGroup::Other], &[SourceGroup::Other]));
        assert_eq!(h.verdict, Verdict::Unexplained);
    }

    fn hook_with_groups(groups: &[(SourceGroup, serde_json::Value)]) -> crate::model::Hook {
        crate::model::Hook {
            id: "h0".into(),
            class: HookClass::BpfProg,
            kernel_ref: KernelRef::BpfProgTag("deadbeef00112233".into()),
            attach_point: None,
            observations: groups
                .iter()
                .map(|(g, raw)| Observation {
                    source: "test".into(),
                    group: *g,
                    raw: raw.clone(),
                })
                .collect(),
            owner: None,
            props: BTreeMap::new(),
            verdict: Verdict::Unexplained,
            flags: vec![],
        }
    }

    fn prog_hook(tag: &str, obs: &[(&str, serde_json::Value)]) -> crate::model::Hook {
        let mut h = hook_with_groups(&[]);
        h.kernel_ref = KernelRef::BpfProgTag(tag.into());
        h.observations = obs
            .iter()
            .map(|(source, raw)| Observation {
                source: source.to_string(),
                group: if *source == PROG_IDR {
                    SourceGroup::A
                } else {
                    SourceGroup::B
                },
                raw: raw.clone(),
            })
            .collect();
        h
    }

    fn fold(
        hooks: Vec<crate::model::Hook>,
    ) -> BTreeMap<(HookClass, KernelRef), crate::model::Hook> {
        let mut map: BTreeMap<_, _> = hooks
            .into_iter()
            .map(|h| ((h.class, h.kernel_ref.clone()), h))
            .collect();
        fold_bpf_subprogs(&mut map);
        let m = meta(
            &[SourceGroup::A, SourceGroup::B],
            &[SourceGroup::A, SourceGroup::B],
        );
        for h in map.values_mut() {
            check_hook(h, &m);
        }
        map
    }

    fn key(tag: &str) -> (HookClass, KernelRef) {
        (HookClass::BpfProg, KernelRef::BpfProgTag(tag.into()))
    }

    fn idr_prog(ksyms: &[&str]) -> (&'static str, serde_json::Value) {
        (PROG_IDR, json!({"name": "main", "jited_ksyms": ksyms}))
    }

    fn ksym(name: &str, addr: &str) -> (&'static str, serde_json::Value) {
        (BPF_KALLSYMS, json!({"prog_name": name, "addr": addr}))
    }

    #[test]
    fn subprog_symbols_fold_into_their_program() {
        let hooks = fold(vec![
            prog_hook(
                "aa",
                &[
                    idr_prog(&["0xffffffffc0001000", "0xffffffffc0002000"]),
                    ksym("main", "0xffffffffc0001000"),
                ],
            ),
            // Two instances of the same memset subprogram in two programs share a tag.
            prog_hook(
                "bb",
                &[
                    ksym("memset", "0xffffffffc0002000"),
                    ksym("memset", "0xffffffffc0004000"),
                ],
            ),
            prog_hook(
                "dd",
                &[idr_prog(&["0xffffffffc0003000", "0xffffffffc0004000"])],
            ),
        ]);
        assert_eq!(
            hooks.keys().collect::<Vec<_>>(),
            vec![&key("aa"), &key("dd")]
        );
        for h in hooks.values() {
            assert_ne!(h.verdict, Verdict::Inconsistent, "{:?}", h.props);
        }
        let sub: Vec<_> = hooks[&key("aa")]
            .observations
            .iter()
            .filter(|o| o.raw["subprog"] == true)
            .collect();
        assert_eq!(sub.len(), 1);
        assert_eq!(sub[0].raw["prog_name"], "memset");
        assert_eq!(
            hooks[&key("dd")].groups(),
            vec![SourceGroup::A, SourceGroup::B]
        );
    }

    #[test]
    fn symbol_no_program_claims_stays_inconsistent() {
        let hooks = fold(vec![
            prog_hook(
                "aa",
                &[idr_prog(&["0xffffffffc0001000", "0xffffffffc0002000"])],
            ),
            // Hidden from the IDR, along with its own subprogram.
            prog_hook("cc", &[ksym("hidden", "0xffffffffc0005000")]),
            prog_hook("ee", &[ksym("helper", "0xffffffffc0006000")]),
            // Same tag as a subprogram of aa, but at an address aa doesn't own.
            prog_hook(
                "bb",
                &[
                    ksym("memset", "0xffffffffc0002000"),
                    ksym("memset", "0xffffffffc0007000"),
                ],
            ),
        ]);
        for tag in ["bb", "cc", "ee"] {
            let h = &hooks[&key(tag)];
            assert_eq!(h.verdict, Verdict::Inconsistent, "{tag}");
            assert_eq!(
                h.props["inconsistency"],
                "in kallsyms but not the bpf prog IDR"
            );
        }
        assert_eq!(hooks[&key("bb")].observations.len(), 1);
    }

    #[test]
    fn hidden_addresses_match_nothing() {
        // kptr_restrict zeroes both views' addresses.
        let hooks = fold(vec![
            prog_hook("aa", &[idr_prog(&["0x0", "0x0"]), ksym("main", "0x0")]),
            prog_hook("bb", &[ksym("memset", "0x0")]),
        ]);
        assert_eq!(hooks[&key("bb")].verdict, Verdict::Inconsistent);
    }

    #[test]
    fn b_not_a_is_inconsistent() {
        let mut h = hook_with_groups(&[(SourceGroup::B, json!({}))]);
        check_hook(
            &mut h,
            &meta(&[SourceGroup::A, SourceGroup::B], &[SourceGroup::B]),
        );
        assert_eq!(h.verdict, Verdict::Inconsistent);
    }

    fn held(source: &str, raw: serde_json::Value) -> Observation {
        Observation { source: source.into(), group: SourceGroup::C, raw }
    }

    #[test]
    fn c_not_a_names_every_holder() {
        let mut h = hook_with_groups(&[]);
        h.observations = vec![
            held("bpffs_pins", json!({"pin": "/sys/fs/bpf/x"})),
            held("bpf_cgroup_attach", json!({"cgroup": "/"})),
            held("bpf_cgroup_attach", json!({"cgroup": "/a"})),
        ];
        check_hook(&mut h, &meta(&[SourceGroup::A, SourceGroup::C], &[SourceGroup::C]));
        assert_eq!(h.verdict, Verdict::Inconsistent);
        assert_eq!(
            h.props["inconsistency"],
            "in a bpffs pin and a cgroup attachment but not the bpf prog IDR"
        );
    }

    #[test]
    fn links_are_checked_against_the_link_idr_when_it_ran() {
        let mut link = hook_with_groups(&[]);
        link.class = HookClass::BpfLink;
        link.kernel_ref = KernelRef::BpfLinkId(4);
        link.observations = vec![held("proc_bpf_fdinfo", json!({"pid": 9, "link_id": 4}))];
        let mut m = meta(&[SourceGroup::A, SourceGroup::C], &[SourceGroup::C]);
        let mut old_kernel = link.clone();
        check_hook(&mut old_kernel, &m);
        assert_ne!(old_kernel.verdict, Verdict::Inconsistent, "no link IDR walk, nothing to miss");
        m.ran_sources.insert("bpf_link_idr".into());
        check_hook(&mut link, &m);
        assert_eq!(link.verdict, Verdict::Inconsistent);
        assert_eq!(link.props["inconsistency"], "in a process fd but not the bpf link IDR");
    }

    #[test]
    fn a_cgroup_program_missing_from_the_idr_is_inconsistent() {
        let mut h = hook_with_groups(&[]);
        h.kernel_ref = KernelRef::Other("bpf_prog_id:77".into());
        h.observations = vec![held(
            "bpf_cgroup_attach",
            json!({"prog_id": 77, "cgroup": "/hgn", "attach_type_name": "cgroup_inet_egress", "id_lookup": "ENOENT"}),
        )];
        check_hook(&mut h, &meta(&[SourceGroup::A, SourceGroup::C], &[SourceGroup::C]));
        assert_eq!(h.verdict, Verdict::Inconsistent);
        assert_eq!(
            h.props["inconsistency"],
            "attached to cgroup_inet_egress /hgn as program 77, but the bpf prog IDR has no program 77"
        );
    }

    #[test]
    fn c_not_a_is_inconsistent() {
        let mut h = hook_with_groups(&[(SourceGroup::C, json!({"pid": 1234}))]);
        check_hook(
            &mut h,
            &meta(&[SourceGroup::A, SourceGroup::C], &[SourceGroup::C]),
        );
        assert_eq!(h.verdict, Verdict::Inconsistent);
    }

    #[test]
    fn a_only_when_b_ran_empty_is_not_inconsistent() {
        // Group B ran but found nothing (JIT off) — A-only is benign.
        let mut h =
            hook_with_groups(&[(SourceGroup::A, json!({"run_cnt": 5, "run_time_ns": 100}))]);
        check_hook(
            &mut h,
            &meta(
                &[SourceGroup::A, SourceGroup::B],
                &[SourceGroup::A], // B ran but produced no obs
            ),
        );
        assert_eq!(h.verdict, Verdict::Unexplained); // unchanged
    }

    #[test]
    fn a_and_b_seen_is_consistent() {
        let mut h = hook_with_groups(&[
            (SourceGroup::A, json!({"run_cnt": 10, "run_time_ns": 500})),
            (SourceGroup::B, json!({})),
        ]);
        check_hook(
            &mut h,
            &meta(
                &[SourceGroup::A, SourceGroup::B],
                &[SourceGroup::A, SourceGroup::B],
            ),
        );
        assert_eq!(h.verdict, Verdict::Unexplained); // attribution sets final verdict
    }

    #[test]
    fn not_firing_flag_set_when_run_cnt_zero() {
        let mut h = hook_with_groups(&[(
            SourceGroup::A,
            json!({"run_cnt": 0, "run_time_ns": 0, "stats_enabled": true}),
        )]);
        check_hook(&mut h, &meta(&[SourceGroup::A], &[SourceGroup::A]));
        assert!(h.flags.contains(&Flag::NotFiring));
    }

    #[test]
    fn not_firing_not_set_when_stats_disabled() {
        let mut h = hook_with_groups(&[(
            SourceGroup::A,
            json!({"run_cnt": 0, "run_time_ns": 0, "stats_enabled": false}),
        )]);
        check_hook(&mut h, &meta(&[SourceGroup::A], &[SourceGroup::A]));
        assert!(!h.flags.contains(&Flag::NotFiring));
    }

    #[test]
    fn not_firing_not_set_when_run_cnt_nonzero() {
        let mut h = hook_with_groups(&[(
            SourceGroup::A,
            json!({"run_cnt": 1, "run_time_ns": 1000, "stats_enabled": true}),
        )]);
        check_hook(&mut h, &meta(&[SourceGroup::A], &[SourceGroup::A]));
        assert!(!h.flags.contains(&Flag::NotFiring));
    }

    #[test]
    fn not_firing_not_set_without_group_a() {
        // Only group B obs — no run_cnt data — should not set NotFiring.
        let mut h = hook_with_groups(&[(SourceGroup::B, json!({}))]);
        // Need A in ran_groups to avoid Inconsistent verdict check;
        // group B didn't run so we can't set A-not-B.
        // For this test just check the flag behavior.
        let mut h2 = hook_with_groups(&[(SourceGroup::A, json!({}))]);
        check_hook(&mut h2, &meta(&[SourceGroup::A], &[SourceGroup::A]));
        // run_cnt absent (not 0) → no flag
        assert!(!h2.flags.contains(&Flag::NotFiring));
        // h with B-only and A ran → Inconsistent, but still no NotFiring
        check_hook(
            &mut h,
            &meta(&[SourceGroup::A, SourceGroup::B], &[SourceGroup::B]),
        );
        assert!(!h.flags.contains(&Flag::NotFiring));
    }

    fn tracing_link(obj_id: u32, btf_id: u32) -> (&'static str, serde_json::Value) {
        (
            LINK_IDR,
            json!({
                "id": 4, "link_type_name": "tracing", "prog_id": 31,
                "attach_type_name": "lsm_mac",
                "target_obj_id": obj_id, "target_btf_id": btf_id,
            }),
        )
    }

    fn unpatched(h: &crate::model::Hook) -> Option<&str> {
        h.flags.iter().find_map(|f| match f {
            Flag::Unpatched(why) => Some(why.as_str()),
            _ => None,
        })
    }

    fn unreachable(h: &crate::model::Hook) -> Option<&str> {
        h.flags.iter().find_map(|f| match f {
            Flag::Unreachable(why) => Some(why.as_str()),
            _ => None,
        })
    }

    fn lsm_prog(id: u64, func: &str) -> (&'static str, serde_json::Value) {
        (
            PROG_IDR,
            json!({"id": id, "prog_type_name": "lsm", "attach_func": func}),
        )
    }

    /// Prog 31 on file_open, attached by the link `tracing_link` builds.
    fn lsm_meta(active: Option<&str>, slots: Option<&[(&str, bool)]>) -> ScanMeta {
        let mut m = all_meta();
        m.trampolines.insert(6442527655);
        m.active_lsms = active.map(|a| a.split(',').map(str::to_string).collect());
        m.bpf_lsm_slots =
            slots.map(|s| s.iter().map(|(h, on)| (h.to_string(), *on)).collect());
        let prog = hook_of(HookClass::BpfProg, &[lsm_prog(31, "bpf_lsm_file_open")]);
        let link = hook_of(HookClass::BpfLink, &[tracing_link(1, 76711)]);
        m.lsm_progs = lsm_progs([&prog, &link]);
        m.lsm_linked = lsm_linked([&prog, &link]);
        m
    }

    #[test]
    fn lsm_link_is_unreachable_without_the_bpf_lsm() {
        // Stock Ubuntu: the BPF LSM is built in but not in lsm=
        let m = lsm_meta(Some("lockdown,capability,landlock,yama,apparmor"), None);
        let mut link = hook_of(HookClass::BpfLink, &[tracing_link(1, 76711)]);
        check_hook(&mut link, &m);
        assert_eq!(unpatched(&link), None, "its trampoline is patched in");
        assert_eq!(
            unreachable(&link),
            Some("the BPF LSM isn't active (active LSMs: lockdown,capability,landlock,yama,apparmor), so security_file_open() never calls bpf_lsm_file_open")
        );
        assert_ne!(link.verdict, Verdict::Inconsistent);
        let mut prog = hook_of(HookClass::BpfProg, &[lsm_prog(31, "bpf_lsm_file_open")]);
        check_hook(&mut prog, &m);
        assert!(unreachable(&prog).is_some());
    }

    #[test]
    fn lsm_link_with_the_bpf_lsm_active_is_reachable() {
        let m = lsm_meta(Some("lockdown,capability,selinux,bpf"), Some(&[("file_open", true)]));
        let mut link = hook_of(HookClass::BpfLink, &[tracing_link(1, 76711)]);
        check_hook(&mut link, &m);
        assert_eq!(unreachable(&link), None);
        // Unread list and no kernel memory: nothing to say
        let mut link = hook_of(HookClass::BpfLink, &[tracing_link(1, 76711)]);
        check_hook(&mut link, &lsm_meta(None, None));
        assert_eq!(unreachable(&link), None);
    }

    #[test]
    fn lsm_link_needs_a_callable_bpf_slot_for_its_hook() {
        let m = lsm_meta(Some("capability,bpf"), Some(&[("file_open", false)]));
        let mut link = hook_of(HookClass::BpfLink, &[tracing_link(1, 76711)]);
        check_hook(&mut link, &m);
        assert_eq!(unreachable(&link), Some("the bpf slot for file_open is switched off"));
        let m = lsm_meta(Some("capability,bpf"), Some(&[("bprm_check_security", true)]));
        let mut link = hook_of(HookClass::BpfLink, &[tracing_link(1, 76711)]);
        check_hook(&mut link, &m);
        assert_eq!(
            unreachable(&link),
            Some("the LSM hook tables hold no bpf entry for file_open")
        );
    }

    #[test]
    fn unlinked_or_non_lsm_programs_are_not_checked() {
        let mut m = lsm_meta(Some("capability,apparmor"), None);
        m.lsm_linked.clear();
        let mut prog = hook_of(HookClass::BpfProg, &[lsm_prog(31, "bpf_lsm_file_open")]);
        check_hook(&mut prog, &m);
        assert_eq!(unreachable(&prog), None, "loaded but never attached");
        let fentry = (
            LINK_IDR,
            json!({"id": 5, "link_type_name": "tracing", "prog_id": 40,
                   "attach_type_name": "trace_fentry", "target_obj_id": 1, "target_btf_id": 76711}),
        );
        let mut link = hook_of(HookClass::BpfLink, &[fentry]);
        check_hook(&mut link, &m);
        assert_eq!(unreachable(&link), None);
    }

    #[test]
    fn bpf_slots_in_memory_must_match_the_active_list() {
        let mut m = lsm_meta(Some("capability,apparmor"), Some(&[("file_open", true)]));
        m.ran_sources.insert(LSM.into());
        let mut h = hook_of(
            HookClass::Lsm,
            &[(LSM, json!({"lsm": "bpf", "slots": [{"hook": "file_open", "active": true}]}))],
        );
        h.kernel_ref = KernelRef::Other("lsm:bpf".into());
        check_hook(&mut h, &m);
        assert_eq!(h.verdict, Verdict::Inconsistent);
        assert_eq!(
            bpf_lsm_slots([&h], &m.ran_sources),
            Some(HashMap::from([("file_open".to_string(), true)]))
        );
        m.active_lsms = Some(vec!["capability".into(), "bpf".into()]);
        let mut h2 = h.clone();
        h2.verdict = Verdict::Unexplained;
        h2.props.clear();
        check_hook(&mut h2, &m);
        assert_ne!(h2.verdict, Verdict::Inconsistent);
    }

    #[test]
    fn trampolines_are_keyed_from_direct_calls() {
        let ef = hook_of(
            HookClass::Ftrace,
            &[(
                ENABLED_FUNCTIONS,
                json!({"direct": [{"target": "bpf_trampoline_6442527655+0x0/0xed", "jmp": true}]}),
            )],
        );
        assert_eq!(trampolines([&ef]), HashSet::from([6442527655]));
    }

    #[test]
    fn tracing_link_with_its_trampoline_is_patched() {
        // 6442527655 = 1 << 32 | 0x80000000 | 76711
        let mut m = all_meta();
        m.trampolines.insert(6442527655);
        let mut h = hook_of(HookClass::BpfLink, &[tracing_link(1, 76711)]);
        check_hook(&mut h, &m);
        assert_eq!(unpatched(&h), None);
    }

    #[test]
    fn tracing_link_without_its_trampoline_is_unpatched() {
        let mut m = all_meta();
        m.trampolines.insert(6442527655);
        let mut h = hook_of(HookClass::BpfLink, &[tracing_link(1, 76712)]);
        check_hook(&mut h, &m);
        assert_eq!(
            unpatched(&h),
            Some("bpf_trampoline_6442527656 not in enabled_functions")
        );
        assert_ne!(h.verdict, Verdict::Inconsistent);
    }

    #[test]
    fn trampoline_check_needs_enabled_functions() {
        let mut m = all_meta();
        m.ran_sources.remove(ENABLED_FUNCTIONS);
        let mut h = hook_of(HookClass::BpfLink, &[tracing_link(1, 76712)]);
        check_hook(&mut h, &m);
        assert_eq!(unpatched(&h), None);
    }

    #[test]
    fn links_on_bpf_programs_and_other_links_are_not_checked() {
        let mut m = all_meta();
        m.progs_on_progs.insert(31);
        let mut h = hook_of(HookClass::BpfLink, &[tracing_link(1, 76712)]);
        check_hook(&mut h, &m);
        assert_eq!(unpatched(&h), None);

        let cgroup = (LINK_IDR, json!({"link_type_name": "cgroup", "prog_id": 7}));
        let mut h = hook_of(HookClass::BpfLink, &[cgroup]);
        check_hook(&mut h, &all_meta());
        assert_eq!(unpatched(&h), None);
    }

    #[test]
    fn progs_on_progs_come_from_the_idr() {
        let prog = |id: u64, ty: &str, obj: u64| {
            prog_hook(
                &format!("{id:016x}"),
                &[(
                    PROG_IDR,
                    json!({"id": id, "prog_type_name": ty, "attach_btf_obj_id": obj}),
                )],
            )
        };
        let hooks = [
            prog(1, "tracing", 1),
            prog(2, "tracing", 0),
            prog(3, "ext", 0),
            prog(4, "kprobe", 0),
        ];
        assert_eq!(progs_on_progs(&hooks), HashSet::from([2, 3]));
    }

    #[test]
    fn ftrace_off_unpatches_every_tracing_link() {
        let mut m = all_meta();
        m.ftrace_enabled = Some(false);
        let mut h = hook_of(HookClass::BpfLink, &[tracing_link(1, 76711)]);
        check_hook(&mut h, &m);
        assert_eq!(unpatched(&h), Some("ftrace_enabled=0"));
    }

    fn listed_kprobe(sym: &str, ftrace: bool, disabled: bool) -> (&'static str, serde_json::Value) {
        (
            KPROBES_LIST,
            json!({"type": "kprobe", "sym": sym, "module": null,
                   "ftrace": ftrace, "disabled": disabled, "gone": false}),
        )
    }

    #[test]
    fn ftrace_kprobe_on_a_listed_function_is_patched() {
        let mut m = all_meta();
        m.ftrace_sites.insert("do_unlinkat".into());
        let mut h = kprobe_hook(&[listed_kprobe("do_unlinkat", true, false)]);
        check_hook(&mut h, &m);
        assert_eq!(unpatched(&h), None);
    }

    #[test]
    fn ftrace_kprobe_missing_from_enabled_functions_is_unpatched() {
        let mut h = kprobe_hook(&[listed_kprobe("do_unlinkat", true, false)]);
        check_hook(&mut h, &all_meta());
        assert_eq!(
            unpatched(&h),
            Some("1 [FTRACE] kprobe(s) on do_unlinkat, but enabled_functions doesn't list it")
        );
    }

    #[test]
    fn breakpoint_and_disabled_kprobes_are_not_ftrace_sites() {
        let mut h = kprobe_hook(&[
            listed_kprobe("do_unlinkat", false, false),
            listed_kprobe("do_unlinkat", true, true),
        ]);
        check_hook(&mut h, &all_meta());
        assert_eq!(unpatched(&h), None);
    }

    #[test]
    fn kill_switches_unpatch_kprobes() {
        let mut m = all_meta();
        m.kprobes_enabled = Some(false);
        let mut h = kprobe_hook(&[listed_kprobe("do_unlinkat", false, false)]);
        check_hook(&mut h, &m);
        assert_eq!(unpatched(&h), Some("kprobes/enabled=0"));

        let mut m = all_meta();
        m.ftrace_enabled = Some(false);
        m.ran_sources.remove(ENABLED_FUNCTIONS);
        let mut h = kprobe_hook(&[listed_kprobe("do_unlinkat", true, false)]);
        check_hook(&mut h, &m);
        assert_eq!(unpatched(&h), Some("ftrace_enabled=0"));
    }

    #[test]
    fn ftrace_off_makes_enabled_ops_unpatched_not_inconsistent() {
        let mut m = all_meta();
        m.ftrace_enabled = Some(false);
        let mut h = hook_of(HookClass::Ftrace, &[ops(true, "kallsyms", None)]);
        check_hook(&mut h, &m);
        assert_ne!(h.verdict, Verdict::Inconsistent, "{:?}", h.props);
        assert_eq!(unpatched(&h), Some("ftrace_enabled=0"));
    }

    // ── uprobes ─────────────────────────────────────────────────────────

    fn uprobe_hook(key: &str, obs: &[(&str, serde_json::Value)]) -> crate::model::Hook {
        let mut h = hook_of(HookClass::Uprobe, obs);
        h.kernel_ref = KernelRef::Other(key.into());
        h
    }

    fn kmem_uprobe(nlink: u32, path: Option<&str>, kind: &str) -> (&'static str, serde_json::Value) {
        (
            UPROBES_MEMORY,
            json!({
                "ino": 77, "nlink": nlink, "offset": 0x3e2a0, "path": path,
                "mapped": path.is_some(),
                "symbol": path.map(|_| "SSL_write"),
                "capability": path.map(|_| "tls_plaintext"),
                "consumers": [{"kind": kind, "handler": "uprobe_dispatcher",
                               "handler_ref": {"addr": "0xffffffff81000000", "symbol": "uprobe_dispatcher",
                                               "module": null, "backing": "kallsyms"}}],
            }),
        )
    }

    fn uprobe_meta() -> ScanMeta {
        let mut m = all_meta();
        m.ran_sources.insert(UPROBES_MEMORY.into());
        m
    }

    fn unreachable_why(h: &crate::model::Hook) -> Option<String> {
        h.flags.iter().find_map(|f| match f {
            Flag::Unreachable(w) => Some(w.clone()),
            _ => None,
        })
    }

    #[test]
    fn a_uprobe_on_a_mapped_file_is_reachable_and_named() {
        let mut h = uprobe_hook(
            "uprobe:inode 77+0x3e2a0",
            &[kmem_uprobe(1, Some("/usr/lib64/libssl.so.3"), "trace_uprobe")],
        );
        check_hook(&mut h, &uprobe_meta());
        assert_eq!(unreachable_why(&h), None);
        assert_eq!(h.props["symbol"], "SSL_write");
        assert_eq!(h.props["capability"], "tls_plaintext");
        assert_eq!(h.props["path"], "/usr/lib64/libssl.so.3");
        assert_ne!(h.verdict, Verdict::Inconsistent);

        // Not mapped, but still linked: the next process to map it hits it
        let mut h = uprobe_hook("uprobe:inode 77+0x3e2a0", &[kmem_uprobe(1, None, "trace_uprobe")]);
        check_hook(&mut h, &uprobe_meta());
        assert_eq!(unreachable_why(&h), None);
    }

    #[test]
    fn a_uprobe_on_a_replaced_file_nobody_maps_is_unreachable() {
        let mut h = uprobe_hook("uprobe:inode 77+0x3e2a0", &[kmem_uprobe(0, None, "trace_uprobe")]);
        check_hook(&mut h, &uprobe_meta());
        assert_eq!(
            unreachable_why(&h).as_deref(),
            Some("the probed file was deleted or replaced, and no process still maps it")
        );
        // A process that mapped it before still hits it
        let mut h = uprobe_hook(
            "uprobe:inode 77+0x3e2a0",
            &[kmem_uprobe(0, Some("/tmp/hgn/libssl.so.3 (deleted)"), "trace_uprobe")],
        );
        check_hook(&mut h, &uprobe_meta());
        assert_eq!(unreachable_why(&h), None);
    }

    #[test]
    fn a_held_uprobe_on_a_path_the_kernel_doesnt_probe_is_unreachable() {
        let held = (
            "proc_perf_events",
            json!({"pid": 9, "fd_type": "uprobe", "name": "/tmp/hgn/libssl.so.3", "offset": 0x3e2a0}),
        );
        let mut h = uprobe_hook("uprobe:inode 99+0x3e2a0", &[held.clone()]);
        check_hook(&mut h, &uprobe_meta());
        assert_eq!(
            unreachable_why(&h).as_deref(),
            Some("no uprobe is on the file now at /tmp/hgn/libssl.so.3: it was replaced after the probe was made")
        );
        // Without the kernel's table, nothing to compare with
        let mut h = uprobe_hook("uprobe:inode 99+0x3e2a0", &[held]);
        check_hook(&mut h, &all_meta());
        assert_eq!(unreachable_why(&h), None);
        // A link naming a deleted file
        let mut h = uprobe_hook(
            "uprobe:/tmp/hgn/libssl.so.3+0x3e2a0",
            &[("bpf_link_idr", json!({"path": "/tmp/hgn/libssl.so.3 (deleted)", "deleted": true}))],
        );
        check_hook(&mut h, &uprobe_meta());
        assert_eq!(
            unreachable_why(&h).as_deref(),
            Some("the probed file /tmp/hgn/libssl.so.3 was deleted or replaced")
        );
        // A tracefs uprobe that isn't enabled isn't in the kernel's table
        let mut h = uprobe_hook(
            "uprobe:inode 99+0x42000",
            &[(DYNAMIC_EVENTS, json!({"target": "/usr/bin/bash:0x00042000", "path": "/usr/bin/bash"}))],
        );
        check_hook(&mut h, &uprobe_meta());
        assert_eq!(unreachable_why(&h), None);
        assert_eq!(h.props["path"], "/usr/bin/bash");
    }

    #[test]
    fn a_uprobe_multi_handler_with_no_uprobe_multi_link_is_inconsistent() {
        let obs = [kmem_uprobe(1, Some("/usr/bin/bash"), "bpf_uprobe_multi")];
        let mut m = uprobe_meta();
        m.uprobe_multi_links = Some(1);
        let mut h = uprobe_hook("uprobe:inode 77+0x3e2a0", &obs);
        check_hook(&mut h, &m);
        assert_ne!(h.verdict, Verdict::Inconsistent);
        m.uprobe_multi_links = Some(0);
        check_hook(&mut h, &m);
        assert_eq!(h.verdict, Verdict::Inconsistent);
        let mut h = uprobe_hook("uprobe:inode 77+0x3e2a0", &obs);
        m.uprobe_multi_links = None;
        check_hook(&mut h, &m);
        assert_ne!(h.verdict, Verdict::Inconsistent, "the link IDR wasn't walked");
    }

    #[test]
    fn a_uprobe_handler_in_no_module_is_unbacked() {
        let (src, mut raw) = kmem_uprobe(1, Some("/usr/bin/bash"), "other");
        raw["consumers"][0]["handler"] = json!("0xffffffffc0de0000");
        raw["consumers"][0]["handler_ref"] =
            json!({"addr": "0xffffffffc0de0000", "symbol": null, "module": null, "backing": "none"});
        let mut h = uprobe_hook("uprobe:inode 77+0x3e2a0", &[(src, raw)]);
        check_hook(&mut h, &uprobe_meta());
        assert!(h.flags.contains(&Flag::UnbackedCode("0xffffffffc0de0000".into())));
        assert_eq!(h.verdict, Verdict::Inconsistent);
    }

    // ── cgroup reach ────────────────────────────────────────────────────

    fn attached(cgroup: &str, below: u64, runs: u64, shadowed: &[&str], by: &[u64]) -> (&'static str, serde_json::Value) {
        (
            "bpf_cgroup_attach",
            json!({"cgroup": cgroup, "attach_type_name": "cgroup_inet_egress", "prog_id": 10,
                   "processes_below": below, "runs_for": runs, "shadowed_in": shadowed, "replaced_by": by}),
        )
    }

    #[test]
    fn a_cgroup_program_overridden_below_is_shadowed() {
        let mut h = hook_of(HookClass::BpfProg, &[attached("/guard", 2, 1, &["/guard/escape"], &[11])]);
        check_hook(&mut h, &all_meta());
        assert!(h.flags.contains(&Flag::Shadowed(
            "cgroup_inet_egress /guard: for the processes in /guard/escape, program 11 runs there instead".into()
        )));
        assert!(!h.flags.iter().any(|f| matches!(f, Flag::Unreachable(_))));
    }

    #[test]
    fn a_cgroup_program_with_no_process_below_is_unreachable() {
        let mut h = hook_of(
            HookClass::BpfProg,
            &[attached("/hgn", 0, 0, &[], &[]), attached("/hgn2", 0, 0, &[], &[])],
        );
        check_hook(&mut h, &all_meta());
        assert!(h.flags.contains(&Flag::Unreachable("no process is in /hgn, /hgn2 or below".into())));
        // One attachment with processes is enough
        let mut h = hook_of(
            HookClass::BpfProg,
            &[attached("/hgn", 0, 0, &[], &[]), attached("/system.slice/a.service", 1, 1, &[], &[])],
        );
        check_hook(&mut h, &all_meta());
        assert!(h.flags.is_empty());
    }
}
