//! Hook catalog: known-good programs and their expected ownership signatures.
//!
//! The catalog is the source of `Verdict::Known` — it means "we expected this
//! hook and can name the product it belongs to."
//!
//! Schema:
//!   name            human-readable product name
//!   vendor          vendor / project name shown in output
//!   prog_name_pats  BPF prog name substrings (case-insensitive)
//!   exe_substrings  substrings of the executable path (case-sensitive)
//!   pkg_prefixes    prefixes of the RPM/dpkg package name
//!
//! Matching: any one field match is sufficient to call it Known.  An entry
//! that matches on exe_substring or pkg_prefix but not prog_name is still
//! Known; the catalog asserts "this vendor's programs are expected".
//!
//! Source files in catalog/entries/*.yaml define the same schema; the
//! hardcoded entries here are generated from them and kept in sync manually
//! until a build-script codegen step is added.

use std::collections::{HashMap, HashSet};

use crate::model::{Flag, Hook, HookClass, Owner, Verdict};

#[derive(Debug, Clone)]
pub struct CatalogEntry {
    pub name: &'static str,
    pub vendor: &'static str,
    pub prog_name_pats: &'static [&'static str],
    pub exe_substrings: &'static [&'static str],
    pub pkg_prefixes: &'static [&'static str],
}

/// The initial catalog v0.  Covers the most common security agents.
pub static CATALOG: &[CatalogEntry] = &[
    CatalogEntry {
        name: "Falco",
        vendor: "Falco/CNCF",
        prog_name_pats: &["falco"],
        exe_substrings: &["/falco", "/usr/bin/falco"],
        pkg_prefixes: &["falco"],
    },
    CatalogEntry {
        name: "Tetragon",
        vendor: "Cilium/CNCF",
        prog_name_pats: &["tetragon", "tgtp_", "tgls_"],
        exe_substrings: &["/tetragon"],
        pkg_prefixes: &["tetragon"],
    },
    CatalogEntry {
        name: "Tracee",
        vendor: "Aqua Security",
        prog_name_pats: &["tracee"],
        exe_substrings: &["/tracee"],
        pkg_prefixes: &["tracee"],
    },
    CatalogEntry {
        name: "bpftrace",
        vendor: "bpftrace",
        prog_name_pats: &["bpftrace"],
        exe_substrings: &["/bpftrace"],
        pkg_prefixes: &["bpftrace"],
    },
    CatalogEntry {
        name: "systemd",
        vendor: "systemd",
        prog_name_pats: &["systemd"],
        exe_substrings: &["/systemd", "/lib/systemd"],
        pkg_prefixes: &["systemd"],
    },
    CatalogEntry {
        name: "huginn",
        vendor: "huginn",
        prog_name_pats: &["huginn"],
        exe_substrings: &["/huginn"],
        pkg_prefixes: &["huginn"],
    },
    // Common Linux networking and security subsystems that install BPF hooks.
    CatalogEntry {
        name: "cilium",
        vendor: "Cilium",
        prog_name_pats: &["cilium", "cil_"],
        exe_substrings: &["/cilium"],
        pkg_prefixes: &["cilium"],
    },
    CatalogEntry {
        name: "katran",
        vendor: "Meta",
        prog_name_pats: &["katran"],
        exe_substrings: &["/katran"],
        pkg_prefixes: &["katran"],
    },
    CatalogEntry {
        name: "heimdall",
        vendor: "erhlabs",
        // Generic program names (bprm_check_security, socket_connect, tamper_*):
        // matched by the agent process that holds them
        prog_name_pats: &[],
        exe_substrings: &["/heimdall-agent"],
        pkg_prefixes: &["heimdall"],
    },
    // Socket filters on its DHCP (n-dhcp4) and ARP (n-acd) packet sockets,
    // held through the sockets (kmem_socket_filters names the process)
    CatalogEntry {
        name: "NetworkManager",
        vendor: "NetworkManager",
        prog_name_pats: &[],
        exe_substrings: &["/NetworkManager"],
        pkg_prefixes: &["NetworkManager"],
    },
    CatalogEntry {
        name: "tc (iproute2)",
        vendor: "iproute2",
        prog_name_pats: &[],
        exe_substrings: &["/tc", "/ip"],
        pkg_prefixes: &["iproute", "iproute2"],
    },
];

/// A BPF program the kernel loads itself, at boot or as a bpffs is mounted.
/// No process holds one, so nothing names an owner the way an agent's
/// executable does; it is told by everything the kernel's own copy has.
#[derive(Debug, Clone)]
pub struct KernelProg {
    /// The program's name (BPF names are cut to 15 bytes)
    pub name: &'static str,
    /// Its type, as `prog_type_name` reports it
    pub prog_type: &'static str,
    /// The kernel function it attaches to (`attach_btf_id` in vmlinux's or
    /// a module's BTF)
    pub attach_func: &'static str,
    pub vendor: &'static str,
}

pub static KERNEL_PROGS: &[KernelProg] = &[
    // HID-BPF on 6.3-6.10 (drivers/hid/bpf/entrypoints): fmod_ret on the
    // dispatcher that tail-calls the device programs. 6.11 moved HID-BPF to
    // struct_ops and dropped it.
    KernelProg {
        name: "hid_tail_call",
        prog_type: "tracing",
        attach_func: "__hid_bpf_tail_call",
        vendor: "Linux kernel (HID-BPF)",
    },
    // bpf_preload (kernel/bpf/preload/iterators): the iterators behind the
    // maps.debug and progs.debug files of each bpffs mount. One runs only
    // when its file is read, and hooks nothing.
    KernelProg {
        name: "dump_bpf_map",
        prog_type: "tracing",
        attach_func: "bpf_iter_bpf_map",
        vendor: "Linux kernel (bpf_preload)",
    },
    KernelProg {
        name: "dump_bpf_prog",
        prog_type: "tracing",
        attach_func: "bpf_iter_bpf_prog",
        vendor: "Linux kernel (bpf_preload)",
    },
];

/// The [`KERNEL_PROGS`] entry a program's observation is: its name, type
/// and attach function are all the entry's. None for one without an
/// attach function.
fn kernel_prog_of(raw: &serde_json::Value) -> Option<&'static KernelProg> {
    let func = raw["attach_func"].as_str()?;
    KERNEL_PROGS.iter().find(|k| {
        raw["name"].as_str() == Some(k.name)
            && raw["prog_type_name"].as_str() == Some(k.prog_type)
            && func == k.attach_func
    })
}

/// How many loaded programs (distinct prog ids, held or not) are each of
/// [`KERNEL_PROGS`] in one scan. The kernel loads one of each, so a second
/// is a copy. Programs with the same instructions share a tag, so an exact
/// copy is in the same hook as the kernel's, and programs are counted, not
/// hooks.
pub fn kernel_prog_counts<'a>(
    hooks: impl IntoIterator<Item = &'a Hook>,
) -> HashMap<&'static str, usize> {
    let mut ids: HashMap<&'static str, HashSet<u64>> = HashMap::new();
    for hook in hooks.into_iter().filter(|h| h.class == HookClass::BpfProg) {
        for raw in hook.observations.iter().map(|o| &o.raw) {
            if let (Some(k), Some(id)) = (kernel_prog_of(raw), raw["id"].as_u64()) {
                ids.entry(k.name).or_default().insert(id);
            }
        }
    }
    ids.into_iter()
        .map(|(name, ids)| (name, ids.len()))
        .collect()
}

/// The kernel's own program this hook is, if it is one: a BPF program
/// no process holds whose name, type and attach function are all the
/// kernel's, and the only program in the scan that is (`counts`, from
/// [`kernel_prog_counts`]). One a process holds, one with the name only,
/// or one of two or more matching programs (the kernel's and a copy, which
/// can't be told apart) is not.
pub fn kernel_prog_match(
    hook: &Hook,
    counts: &HashMap<&'static str, usize>,
) -> Option<&'static KernelProg> {
    if hook.class != HookClass::BpfProg
        || !hook.flags.contains(&Flag::Orphan)
        || hook.owner.as_ref().is_some_and(|o| !o.pids.is_empty())
    {
        return None;
    }
    let k = hook
        .observations
        .iter()
        .find_map(|o| kernel_prog_of(&o.raw))?;
    (counts.get(k.name) == Some(&1)).then_some(k)
}

// ── matching ──────────────────────────────────────────────────────────────

/// Check the hook's observations and owner against every catalog entry.
/// Returns the first matching entry, or None.
pub fn catalog_match<'a>(hook: &Hook, owner: &Owner) -> Option<&'a CatalogEntry> {
    CATALOG
        .iter()
        .find(|&entry| matches_entry(entry, hook, owner))
        .map(|v| v as _)
}

fn matches_entry(entry: &CatalogEntry, hook: &Hook, owner: &Owner) -> bool {
    // 1. BPF prog name from observations (group A raw["name"])
    if !entry.prog_name_pats.is_empty() {
        let prog_name = hook
            .observations
            .iter()
            .filter_map(|o| o.raw["name"].as_str())
            .find(|n| !n.is_empty());
        if let Some(name) = prog_name {
            let lower = name.to_lowercase();
            if entry.prog_name_pats.iter().any(|pat| lower.contains(*pat)) {
                return true;
            }
        }
    }

    // 2. Exe path substring
    if let Some(exe) = &owner.exe {
        if entry.exe_substrings.iter().any(|sub| exe.contains(*sub)) {
            return true;
        }
    }

    // 3. Package prefix
    if let Some(pkg) = &owner.package {
        if entry.pkg_prefixes.iter().any(|pre| pkg.starts_with(*pre)) {
            return true;
        }
    }

    // 4. Module name for KernelModule class
    if hook.class == HookClass::KernelModule {
        if let crate::model::KernelRef::Module(mod_name) = &hook.kernel_ref {
            let lower = mod_name.to_lowercase();
            if entry.prog_name_pats.iter().any(|pat| lower.contains(*pat)) {
                return true;
            }
        }
    }

    false
}

/// Look up the entry for a caller known only by its executable and the BPF
/// program name it used, for consumers that see a hook being made rather than
/// a scanned [`Hook`] (e.g. an EDR auditing `bpf()` and `perf_event_open()`
/// calls). Same rules as [`catalog_match`]: program name substrings
/// (case-insensitive) or executable path substrings.
pub fn lookup(exe: Option<&str>, prog_name: Option<&str>) -> Option<&'static CatalogEntry> {
    let prog_name = prog_name.filter(|n| !n.is_empty()).map(str::to_lowercase);
    CATALOG.iter().find(|entry| {
        prog_name
            .as_deref()
            .is_some_and(|name| entry.prog_name_pats.iter().any(|pat| name.contains(*pat)))
            || exe.is_some_and(|exe| entry.exe_substrings.iter().any(|sub| exe.contains(*sub)))
    })
}

/// Apply catalog matching to a hook that already has an owner assigned.
/// Upgrades `Explained` or `Unexplained` → `Known` on a match, and sets
/// `owner.vendor`. The kernel's own programs ([`KERNEL_PROGS`]) get an
/// owner naming the kernel; `kernel_progs` is [`kernel_prog_counts`] over
/// the whole scan.
pub fn apply_catalog(hook: &mut Hook, kernel_progs: &HashMap<&'static str, usize>) {
    if let Some(k) = kernel_prog_match(hook, kernel_progs) {
        hook.verdict = Verdict::Known;
        hook.owner.get_or_insert_with(Owner::default).vendor = Some(k.vendor.to_string());
        return;
    }
    // Clone what we need so we don't borrow hook mutably and immutably.
    let owner_snap = hook.owner.clone().unwrap_or_default();
    if let Some(entry) = catalog_match(hook, &owner_snap) {
        hook.verdict = Verdict::Known;
        if let Some(ref mut owner) = hook.owner {
            owner.vendor = Some(entry.vendor.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HookClass, KernelRef, Observation, SourceGroup};
    use serde_json::json;
    use std::collections::BTreeMap;

    /// Catalog matching for a hook that is the only one in its scan
    fn apply_alone(hook: &mut Hook) {
        let counts = kernel_prog_counts([&*hook]);
        apply_catalog(hook, &counts);
    }

    fn make_hook(class: HookClass, name: &str, exe: &str, pkg: &str) -> Hook {
        Hook {
            id: "h0".into(),
            class,
            kernel_ref: KernelRef::BpfProgTag("aabb".into()),
            attach_point: None,
            observations: vec![Observation {
                source: "bpf_prog_idr".into(),
                group: SourceGroup::A,
                raw: json!({ "name": name }),
            }],
            owner: Some(Owner {
                pids: vec![],
                exe: if exe.is_empty() {
                    None
                } else {
                    Some(exe.into())
                },
                exe_sha256: None,
                package: if pkg.is_empty() {
                    None
                } else {
                    Some(pkg.into())
                },
                vendor: None,
            }),
            props: BTreeMap::new(),
            verdict: Verdict::Unexplained,
            flags: vec![],
        }
    }

    #[test]
    fn falco_matched_by_prog_name() {
        let mut h = make_hook(HookClass::BpfProg, "falco_mmap", "", "");
        apply_alone(&mut h);
        assert_eq!(h.verdict, Verdict::Known);
        assert_eq!(
            h.owner.as_ref().unwrap().vendor.as_deref(),
            Some("Falco/CNCF")
        );
    }

    #[test]
    fn tetragon_matched_by_exe() {
        let mut h = make_hook(
            HookClass::BpfProg,
            "some_prog",
            "/usr/local/bin/tetragon",
            "",
        );
        apply_alone(&mut h);
        assert_eq!(h.verdict, Verdict::Known);
    }

    #[test]
    fn systemd_matched_by_package() {
        let mut h = make_hook(HookClass::BpfProg, "cgroup_sock", "", "systemd-resolved");
        // "systemd-resolved" starts with "systemd" prefix → match
        apply_alone(&mut h);
        assert_eq!(h.verdict, Verdict::Known);
    }

    #[test]
    fn heimdall_matched_by_exe() {
        let mut h = make_hook(
            HookClass::BpfProg,
            "socket_connect",
            "/usr/local/bin/heimdall-agent",
            "",
        );
        apply_alone(&mut h);
        assert_eq!(h.verdict, Verdict::Known);
        assert_eq!(h.owner.as_ref().unwrap().vendor.as_deref(), Some("erhlabs"));
    }

    #[test]
    fn heimdall_prog_name_alone_is_not_enough() {
        // Its program names are generic; without the agent as owner, no match
        let mut h = make_hook(HookClass::BpfProg, "socket_connect", "/sbin/unknown", "");
        apply_alone(&mut h);
        assert_eq!(h.verdict, Verdict::Unexplained);
    }

    #[test]
    fn lookup_by_exe_or_prog_name() {
        assert_eq!(
            lookup(Some("/usr/bin/bpftrace"), None).map(|e| e.name),
            Some("bpftrace")
        );
        assert_eq!(
            lookup(None, Some("Tetragon_Kprobe")).map(|e| e.name),
            Some("Tetragon")
        );
        assert_eq!(
            lookup(Some("/opt/heimdall/heimdall-agent"), Some("socket_connect")).map(|e| e.name),
            Some("heimdall")
        );
        assert!(lookup(Some("/tmp/x"), Some("socket_connect")).is_none());
        assert!(lookup(None, Some("")).is_none());
        assert!(lookup(None, None).is_none());
    }

    #[test]
    fn networkmanager_socket_filter_matched_by_exe() {
        // n-acd's ARP filter: unnamed, held by NetworkManager through its socket
        let mut h = make_hook(HookClass::BpfProg, "", "/usr/sbin/NetworkManager", "");
        apply_alone(&mut h);
        assert_eq!(h.verdict, Verdict::Known);
    }

    #[test]
    fn unknown_prog_stays_unexplained() {
        let mut h = make_hook(
            HookClass::BpfProg,
            "some_internal_prog",
            "/sbin/unknown",
            "",
        );
        apply_alone(&mut h);
        assert_eq!(h.verdict, Verdict::Unexplained);
    }

    fn kernel_prog(name: &str, ty: &str, func: &str) -> Hook {
        let mut h = make_hook(HookClass::BpfProg, name, "", "");
        h.owner = None;
        h.flags.push(Flag::Orphan);
        h.observations[0].raw = json!({
            "id": 2, "name": name, "prog_type_name": ty, "attach_func": func,
        });
        h
    }

    #[test]
    fn kernel_hid_tail_call_is_known() {
        let mut h = kernel_prog("hid_tail_call", "tracing", "__hid_bpf_tail_call");
        apply_alone(&mut h);
        assert_eq!(h.verdict, Verdict::Known);
        assert_eq!(
            h.owner.as_ref().unwrap().vendor.as_deref(),
            Some("Linux kernel (HID-BPF)")
        );
        let mut it = kernel_prog("dump_bpf_prog", "tracing", "bpf_iter_bpf_prog");
        apply_alone(&mut it);
        assert_eq!(it.verdict, Verdict::Known);
    }

    #[test]
    fn impostors_of_kernel_progs_stay_unexplained() {
        // The name on another attach function
        let mut h = kernel_prog("hid_tail_call", "tracing", "do_sys_openat2");
        apply_alone(&mut h);
        assert_eq!(h.verdict, Verdict::Unexplained);
        // Another program type
        let mut h = kernel_prog("hid_tail_call", "kprobe", "__hid_bpf_tail_call");
        apply_alone(&mut h);
        assert_eq!(h.verdict, Verdict::Unexplained);
        // No attach function resolved
        let mut h = kernel_prog("hid_tail_call", "tracing", "");
        h.observations[0].raw["attach_func"] = serde_json::Value::Null;
        apply_alone(&mut h);
        assert_eq!(h.verdict, Verdict::Unexplained);
        // A process holds it: what the kernel loads, nothing does
        let mut h = kernel_prog("hid_tail_call", "tracing", "__hid_bpf_tail_call");
        h.flags.clear();
        h.owner = Some(Owner {
            pids: vec![4242],
            exe: Some("/tmp/x".into()),
            ..Default::default()
        });
        apply_alone(&mut h);
        assert_eq!(h.verdict, Verdict::Unexplained);
    }

    #[test]
    fn a_copy_beside_the_kernels_program_leaves_both_unexplained() {
        let mut real = kernel_prog("hid_tail_call", "tracing", "__hid_bpf_tail_call");
        let mut copy = kernel_prog("hid_tail_call", "tracing", "__hid_bpf_tail_call");
        copy.observations[0].raw["id"] = json!(977);
        let counts = kernel_prog_counts([&real, &copy]);
        apply_catalog(&mut real, &counts);
        apply_catalog(&mut copy, &counts);
        assert_eq!(real.verdict, Verdict::Unexplained);
        assert_eq!(copy.verdict, Verdict::Unexplained);

        // An exact copy has the same tag, so it is in the kernel's hook
        let mut merged = kernel_prog("hid_tail_call", "tracing", "__hid_bpf_tail_call");
        let mut second = merged.observations[0].clone();
        second.raw["id"] = json!(977);
        merged.observations.push(second);
        let counts = kernel_prog_counts([&merged]);
        apply_catalog(&mut merged, &counts);
        assert_eq!(merged.verdict, Verdict::Unexplained);
    }
}
