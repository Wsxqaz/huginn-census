//! Hook catalog: known-good programs and their expected ownership signatures.
//!
//! The catalog is the source of `Verdict::Known`: it means "we expected this
//! hook and can name the product it belongs to."
//!
//! Schema:
//!   name              human-readable product name
//!   vendor            vendor / project name shown in output
//!   prog_name_prefixes  BPF program name prefixes (case-insensitive)
//!   exe_paths         exact paths of the product's executables
//!   packages          exact RPM/dpkg package names (`name-*` sub-packages too)
//!
//! Matching. Everything a loader controls is evidence only where choosing it
//! takes privileges the loader would need anyway:
//!
//! - A hook a process holds is matched by that process alone, never by the
//!   program's name. The process must run in huginn's user namespace (it has
//!   the host's privileges, not ones it made for itself), and either its
//!   executable is one of `exe_paths`, or the executable is in huginn's mount
//!   namespace and one of `packages` owns it.
//! - A BPF program no process holds (pinned, or kept by an attachment) may be
//!   matched by a `prog_name_prefixes` prefix: leaving a program loaded with
//!   no holder takes host privileges. The hook's `known_by` prop says
//!   "program name", so consumers can weigh it below an executable.
//! - Kernel modules are never matched by name: a module names itself.
//!
//! Source files in catalog/entries/*.yaml define the same schema; the
//! hardcoded entries here are generated from them and kept in sync manually
//! until a build-script codegen step is added.

use std::collections::{HashMap, HashSet};

use crate::model::{Hook, HookClass, Owner, Verdict};

#[derive(Debug, Clone)]
pub struct CatalogEntry {
    pub name: &'static str,
    pub vendor: &'static str,
    /// Prefixes of the names of the programs it loads (lowercase), for
    /// programs no process holds
    pub prog_name_prefixes: &'static [&'static str],
    /// Its executables' exact paths
    pub exe_paths: &'static [&'static str],
    /// Its packages' exact names; `name-<anything>` also matches
    pub packages: &'static [&'static str],
}

/// The initial catalog v0.  Covers the most common security agents.
pub static CATALOG: &[CatalogEntry] = &[
    CatalogEntry {
        name: "Falco",
        vendor: "Falco/CNCF",
        prog_name_prefixes: &["falco"],
        exe_paths: &["/usr/bin/falco", "/usr/local/bin/falco"],
        packages: &["falco"],
    },
    CatalogEntry {
        name: "Tetragon",
        vendor: "Cilium/CNCF",
        prog_name_prefixes: &["tetragon", "tgtp_", "tgls_"],
        exe_paths: &["/usr/bin/tetragon", "/usr/local/bin/tetragon"],
        packages: &["tetragon"],
    },
    CatalogEntry {
        name: "Tracee",
        vendor: "Aqua Security",
        prog_name_prefixes: &["tracee"],
        exe_paths: &["/tracee/tracee", "/usr/bin/tracee", "/usr/local/bin/tracee"],
        packages: &["tracee"],
    },
    CatalogEntry {
        name: "bpftrace",
        vendor: "bpftrace",
        prog_name_prefixes: &["bpftrace"],
        exe_paths: &["/usr/bin/bpftrace", "/usr/sbin/bpftrace", "/usr/local/bin/bpftrace"],
        packages: &["bpftrace"],
    },
    CatalogEntry {
        name: "systemd",
        vendor: "systemd",
        prog_name_prefixes: &["systemd"],
        exe_paths: &[
            "/usr/lib/systemd/systemd",
            "/lib/systemd/systemd",
            "/usr/lib/systemd/systemd-udevd",
            "/lib/systemd/systemd-udevd",
            "/usr/lib/systemd/systemd-networkd",
            "/lib/systemd/systemd-networkd",
            "/usr/lib/systemd/systemd-resolved",
            "/lib/systemd/systemd-resolved",
            "/usr/lib/systemd/systemd-oomd",
            "/lib/systemd/systemd-oomd",
            "/usr/lib/systemd/systemd-journald",
            "/lib/systemd/systemd-journald",
            "/usr/lib/systemd/systemd-logind",
            "/lib/systemd/systemd-logind",
        ],
        packages: &["systemd", "udev"],
    },
    CatalogEntry {
        name: "huginn",
        vendor: "huginn",
        prog_name_prefixes: &["huginn"],
        exe_paths: &["/usr/sbin/huginn", "/usr/bin/huginn", "/usr/local/sbin/huginn", "/usr/local/bin/huginn"],
        packages: &["huginn"],
    },
    // Common Linux networking and security subsystems that install BPF hooks.
    CatalogEntry {
        name: "cilium",
        vendor: "Cilium",
        prog_name_prefixes: &["cilium", "cil_"],
        exe_paths: &["/usr/bin/cilium-agent", "/usr/bin/cilium", "/usr/local/bin/cilium-agent"],
        packages: &["cilium"],
    },
    CatalogEntry {
        name: "katran",
        vendor: "Meta",
        prog_name_prefixes: &["katran"],
        exe_paths: &[],
        packages: &["katran"],
    },
    CatalogEntry {
        name: "heimdall",
        vendor: "erhlabs",
        // Generic program names (bprm_check_security, socket_connect, tamper_*):
        // matched by the agent process that holds them
        prog_name_prefixes: &[],
        exe_paths: &["/usr/local/bin/heimdall-agent", "/usr/bin/heimdall-agent", "/opt/heimdall/heimdall-agent"],
        packages: &["heimdall"],
    },
    // Socket filters on its DHCP (n-dhcp4) and ARP (n-acd) packet sockets,
    // held through the sockets (kmem_socket_filters names the process)
    CatalogEntry {
        name: "NetworkManager",
        vendor: "NetworkManager",
        prog_name_prefixes: &[],
        exe_paths: &["/usr/sbin/NetworkManager", "/usr/bin/NetworkManager"],
        packages: &["NetworkManager", "network-manager"],
    },
    CatalogEntry {
        name: "tc (iproute2)",
        vendor: "iproute2",
        prog_name_prefixes: &[],
        exe_paths: &["/usr/sbin/tc", "/sbin/tc", "/usr/bin/tc", "/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"],
        packages: &["iproute", "iproute2"],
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
/// no process holds or pins whose name, type and attach function are all the
/// kernel's, and the only program in the scan that is (`counts`, from
/// [`kernel_prog_counts`]). One a process holds, one with the name only,
/// or one of two or more matching programs (the kernel's and a copy, which
/// can't be told apart) is not.
pub fn kernel_prog_match(
    hook: &Hook,
    counts: &HashMap<&'static str, usize>,
) -> Option<&'static KernelProg> {
    // No process holds it, and nothing pins it but the kernel: bpf_preload
    // pins its iterators' links as each bpffs mount's maps.debug and
    // progs.debug.
    let kernel_pin = |p: &str| p.ends_with("/maps.debug") || p.ends_with("/progs.debug");
    if hook.class != HookClass::BpfProg
        || hook.owner.as_ref().is_some_and(|o| !o.pids.is_empty())
        || hook
            .observations
            .iter()
            .filter_map(|o| o.raw["pin"].as_str())
            .any(|p| !kernel_pin(p))
    {
        return None;
    }
    let k = hook
        .observations
        .iter()
        .find_map(|o| kernel_prog_of(&o.raw))?;
    (counts.get(k.name) == Some(&1)).then_some(k)
}

/// A program that systemd or a container runtime attaches to a cgroup and
/// then closes, so no process holds it. It is told by its type, its name,
/// and every cgroup it is attached to (`bpf_cgroup_attach`): all of them
/// must be the kind that tool makes.
#[derive(Debug, Clone)]
pub struct CgroupFilter {
    pub name: &'static str,
    pub vendor: &'static str,
    /// `prog_type_name`
    pub prog_type: &'static str,
    /// Program names it uses; empty for any (runc's are unnamed)
    pub prog_names: &'static [&'static str],
    /// What every cgroup it is attached to must be
    pub cgroups: fn(&str) -> bool,
}

/// A cgroup systemd made for a unit: a slice, scope, service, socket or
/// mount, at any depth (`/system.slice/systemd-journald.service`).
pub fn unit_cgroup(path: &str) -> bool {
    let Some(top) = path.split('/').find(|p| !p.is_empty()) else {
        return false;
    };
    [".slice", ".scope", ".service", ".socket", ".mount"]
        .iter()
        .any(|s| top.ends_with(s))
}

/// A cgroup a container runtime made: Kubernetes pods (`kubepods...`, under
/// systemd's `kubepods.slice` or the cgroupfs driver's `/kubepods`) and
/// Docker, containerd, CRI-O and Podman containers.
pub fn container_cgroup(path: &str) -> bool {
    path.split('/').any(|p| {
        p.starts_with("kubepods")
            || ["docker-", "cri-containerd-", "crio-", "libpod-"]
                .iter()
                .any(|pre| p.starts_with(pre))
            || p == "docker"
    })
}

pub static CGROUP_FILTERS: &[CgroupFilter] = &[
    // src/core/bpf-firewall.c: IPAddressAllow=, IPAddressDeny=, IPAccounting=
    // (journald, logind and udevd ship with IPAddressDeny=any)
    CgroupFilter {
        name: "systemd IP firewall",
        vendor: "systemd",
        prog_type: "cgroup_skb",
        prog_names: &["sd_fw_ingress", "sd_fw_egress"],
        cgroups: unit_cgroup,
    },
    // src/core/bpf-devices.c: DevicePolicy=, DeviceAllow=
    CgroupFilter {
        name: "systemd device filter",
        vendor: "systemd",
        prog_type: "cgroup_device",
        prog_names: &["sd_devices"],
        cgroups: unit_cgroup,
    },
    // runc, crun: each container's device allowlist
    CgroupFilter {
        name: "container runtime device filter",
        vendor: "container runtime",
        prog_type: "cgroup_device",
        prog_names: &[],
        cgroups: container_cgroup,
    },
];

const CGROUP_ATTACH: &str = "bpf_cgroup_attach";

/// The cgroup filter this hook is: a program no process holds, of the
/// filter's type and name, attached to at least one cgroup and only to
/// cgroups of the filter's kind.
pub fn cgroup_filter_match(hook: &Hook) -> Option<&'static CgroupFilter> {
    if hook.class != HookClass::BpfProg || hook.owner.as_ref().is_some_and(|o| !o.pids.is_empty()) {
        return None;
    }
    let prog_type = hook
        .observations
        .iter()
        .find_map(|o| o.raw["prog_type_name"].as_str())?;
    let name = hook
        .observations
        .iter()
        .find_map(|o| o.raw["name"].as_str())
        .unwrap_or("");
    let cgroups: Vec<&str> = hook
        .observations
        .iter()
        .filter(|o| o.source == CGROUP_ATTACH)
        .filter_map(|o| o.raw["cgroup"].as_str())
        .collect();
    if cgroups.is_empty() {
        return None;
    }
    CGROUP_FILTERS.iter().find(|f| {
        f.prog_type == prog_type
            && (f.prog_names.is_empty() || f.prog_names.contains(&name))
            && cgroups.iter().all(|c| (f.cgroups)(c))
    })
}

// ── matching ──────────────────────────────────────────────────────────────

/// How a hook matched its catalog entry, for the `known_by` prop
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownBy {
    Executable,
    Package,
    ProgramName,
}

impl KnownBy {
    pub fn as_str(self) -> &'static str {
        match self {
            KnownBy::Executable => "executable",
            KnownBy::Package => "package",
            KnownBy::ProgramName => "program name",
        }
    }
}

/// Check the hook's observations and owner against every catalog entry.
/// Returns the first matching entry, or None. See the module docs for the
/// rules.
pub fn catalog_match<'a>(hook: &Hook, owner: &Owner) -> Option<&'a CatalogEntry> {
    catalog_match_by(hook, owner).map(|(e, _)| e)
}

/// [`catalog_match`], and what the match rests on
pub fn catalog_match_by(hook: &Hook, owner: &Owner) -> Option<(&'static CatalogEntry, KnownBy)> {
    CATALOG
        .iter()
        .find_map(|entry| matches_entry(entry, hook, owner).map(|by| (entry, by)))
}

/// `package` is one of `packages`, or a sub-package `name-...` of one
fn package_matches(packages: &[&str], package: &str) -> bool {
    packages.iter().any(|p| {
        package == *p || package.strip_prefix(p).is_some_and(|rest| rest.starts_with('-'))
    })
}

fn matches_entry(entry: &CatalogEntry, hook: &Hook, owner: &Owner) -> Option<KnownBy> {
    if hook.class == HookClass::KernelModule {
        // Only a package can vouch for a module (attribution has already
        // refused a package whose file isn't the loaded module)
        return owner
            .package
            .as_deref()
            .is_some_and(|pkg| package_matches(entry.packages, pkg))
            .then_some(KnownBy::Package);
    }

    if !owner.pids.is_empty() {
        // Held: the holder decides, never the program's name
        if hook.props.contains_key(crate::attribution::HOLDER_USER_NS) {
            return None;
        }
        if owner.exe.as_deref().is_some_and(|exe| entry.exe_paths.contains(&exe)) {
            return Some(KnownBy::Executable);
        }
        // attribution looks the package up only in huginn's mount namespace
        if owner.package.as_deref().is_some_and(|pkg| package_matches(entry.packages, pkg)) {
            return Some(KnownBy::Package);
        }
        return None;
    }

    // Unheld BPF program: its name, which only a privileged loader can leave
    // behind with no holder
    if matches!(hook.class, HookClass::BpfProg | HookClass::BpfLink) && !entry.prog_name_prefixes.is_empty() {
        let name = hook
            .observations
            .iter()
            .filter_map(|o| o.raw["name"].as_str())
            .find(|n| !n.is_empty())?;
        let lower = name.to_lowercase();
        if entry.prog_name_prefixes.iter().any(|pre| lower.starts_with(*pre)) {
            return Some(KnownBy::ProgramName);
        }
    }
    None
}

/// Look up the entry for a caller known only by its executable, for
/// consumers that see a hook being made rather than a scanned [`Hook`] (e.g.
/// an EDR auditing `bpf()` and `perf_event_open()` calls). The caller is a
/// live process, so the same rule as for a held hook applies: its
/// executable's exact path. `prog_name` is accepted for compatibility and
/// ignored: a program's name is the caller's to choose. The caller checks
/// that the process runs in the host's user namespace.
pub fn lookup(exe: Option<&str>, _prog_name: Option<&str>) -> Option<&'static CatalogEntry> {
    let exe = exe?;
    CATALOG.iter().find(|entry| entry.exe_paths.contains(&exe))
}

/// Apply catalog matching to a hook that already has an owner assigned.
/// Upgrades `Explained` or `Unexplained` → `Known` on a match, and sets
/// `owner.vendor`. The kernel's own programs ([`KERNEL_PROGS`]) get an
/// owner naming the kernel, and the cgroup filters systemd and container
/// runtimes leave behind ([`CGROUP_FILTERS`]) one naming the tool;
/// `kernel_progs` is [`kernel_prog_counts`] over
/// the whole scan.
pub fn apply_catalog(hook: &mut Hook, kernel_progs: &HashMap<&'static str, usize>) {
    if let Some(k) = kernel_prog_match(hook, kernel_progs) {
        hook.verdict = Verdict::Known;
        hook.owner.get_or_insert_with(Owner::default).vendor = Some(k.vendor.to_string());
        return;
    }
    if let Some(f) = cgroup_filter_match(hook) {
        hook.verdict = Verdict::Known;
        hook.owner.get_or_insert_with(Owner::default).vendor = Some(f.vendor.to_string());
        hook.props.insert("cgroup_filter".into(), f.name.into());
        return;
    }
    // Clone what we need so we don't borrow hook mutably and immutably.
    let owner_snap = hook.owner.clone().unwrap_or_default();
    if let Some((entry, by)) = catalog_match_by(hook, &owner_snap) {
        hook.verdict = Verdict::Known;
        hook.props.insert("known_by".into(), by.as_str().into());
        if let Some(ref mut owner) = hook.owner {
            owner.vendor = Some(entry.vendor.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Flag, HookClass, KernelRef, Observation, SourceGroup};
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
                // An owner with an executable or package is a holding process
                pids: if exe.is_empty() && pkg.is_empty() { vec![] } else { vec![4242] },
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
    fn lookup_by_exact_exe_only() {
        assert_eq!(
            lookup(Some("/usr/bin/bpftrace"), None).map(|e| e.name),
            Some("bpftrace")
        );
        assert_eq!(
            lookup(Some("/opt/heimdall/heimdall-agent"), Some("socket_connect")).map(|e| e.name),
            Some("heimdall")
        );
        // A name is the caller's to choose, and so is a path that merely
        // contains a product's
        assert!(lookup(None, Some("Tetragon_Kprobe")).is_none());
        assert!(lookup(Some("/tmp/tc"), Some("tetragon_x")).is_none());
        assert!(lookup(Some("/home/u/systemd/x"), None).is_none());
        assert!(lookup(Some("/tmp/x"), Some("socket_connect")).is_none());
        assert!(lookup(None, Some("")).is_none());
        assert!(lookup(None, None).is_none());
    }

    #[test]
    fn a_held_program_is_not_known_by_its_name() {
        // Issue #9: names and path fragments are chosen by whoever loads
        for (name, exe) in [
            ("systemd_x", "/tmp/a.out"),
            ("cil_y", "/home/u/loader"),
            ("falco_z", "/tmp/falco"),
            ("tetragon", "/opt/x/tetragon-ish"),
            ("x", "/tmp/tc"),
            ("x", "/var/tmp/systemd/run"),
            ("x", "/usr/local/bin/heimdall-agent.bak"),
        ] {
            let mut h = make_hook(HookClass::BpfProg, name, exe, "");
            apply_alone(&mut h);
            assert_eq!(h.verdict, Verdict::Unexplained, "{name} held by {exe}");
        }
    }

    #[test]
    fn a_holder_in_its_own_user_namespace_is_never_known() {
        // unshare -Urm: root in a namespace it made, /usr/bin/falco bind-mounted
        let mut h = make_hook(HookClass::BpfProg, "falco_x", "/usr/bin/falco", "");
        h.props.insert(crate::attribution::HOLDER_USER_NS.into(), "other".into());
        h.props.insert(crate::attribution::HOLDER_MOUNT_NS.into(), "other".into());
        apply_alone(&mut h);
        assert_eq!(h.verdict, Verdict::Unexplained);
    }

    #[test]
    fn a_privileged_container_agent_is_known_by_its_exact_path() {
        // Falco as a privileged DaemonSet: another mount namespace, so no
        // package, but the host's user namespace
        let mut h = make_hook(HookClass::BpfProg, "x", "/usr/bin/falco", "");
        h.props.insert(crate::attribution::HOLDER_MOUNT_NS.into(), "other".into());
        apply_alone(&mut h);
        assert_eq!(h.verdict, Verdict::Known);
        assert_eq!(h.props["known_by"], "executable");
    }

    #[test]
    fn packages_match_exactly_or_as_sub_packages() {
        assert!(package_matches(&["systemd"], "systemd"));
        assert!(package_matches(&["systemd"], "systemd-udev"));
        assert!(!package_matches(&["systemd"], "systemdx"));
        assert!(!package_matches(&["iproute"], "iproute2"));
        assert!(package_matches(&["iproute", "iproute2"], "iproute2"));
    }

    #[test]
    fn an_unheld_program_is_known_by_a_name_prefix_only() {
        let mut h = make_hook(HookClass::BpfProg, "cil_from_netdev", "", "");
        apply_alone(&mut h);
        assert_eq!(h.verdict, Verdict::Known);
        assert_eq!(h.props["known_by"], "program name");
        let mut h = make_hook(HookClass::BpfProg, "not_cil_x", "", "");
        apply_alone(&mut h);
        assert_eq!(h.verdict, Verdict::Unexplained);
    }

    #[test]
    fn a_module_is_never_known_by_its_name() {
        let mut h = make_hook(HookClass::KernelModule, "", "", "");
        h.kernel_ref = KernelRef::Module("falco".into());
        h.observations.clear();
        apply_alone(&mut h);
        assert_eq!(h.verdict, Verdict::Unexplained);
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

    #[test]
    fn a_kernel_prog_pinned_elsewhere_is_not_the_kernels() {
        let mut it = kernel_prog("dump_bpf_prog", "tracing", "bpf_iter_bpf_prog");
        it.flags.clear();
        it.observations.push(Observation {
            source: "bpffs_pins".into(),
            group: SourceGroup::C,
            raw: json!({ "pin": "/sys/fs/bpf/progs.debug", "via_link": 1 }),
        });
        apply_alone(&mut it);
        assert_eq!(it.verdict, Verdict::Known);

        let mut h = kernel_prog("hid_tail_call", "tracing", "__hid_bpf_tail_call");
        h.flags.clear();
        h.observations.push(Observation {
            source: "bpffs_pins".into(),
            group: SourceGroup::C,
            raw: json!({ "pin": "/sys/fs/bpf/keep" }),
        });
        apply_alone(&mut h);
        assert_eq!(h.verdict, Verdict::Unexplained);
    }

    fn cgroup_prog(ty: &str, name: &str, cgroups: &[&str]) -> Hook {
        let mut h = make_hook(HookClass::BpfProg, name, "", "");
        h.owner = None;
        h.flags.push(Flag::Orphan);
        h.observations[0].raw = json!({ "id": 9, "name": name, "prog_type_name": ty });
        for c in cgroups {
            h.observations.push(Observation {
                source: "bpf_cgroup_attach".into(),
                group: SourceGroup::C,
                raw: json!({ "cgroup": c, "prog_id": 9, "name": name }),
            });
        }
        h
    }

    #[test]
    fn systemd_and_runtime_cgroup_filters_are_known() {
        let mut h = cgroup_prog(
            "cgroup_skb",
            "sd_fw_ingress",
            &["/system.slice/systemd-journald.service", "/system.slice/systemd-logind.service"],
        );
        apply_alone(&mut h);
        assert_eq!(h.verdict, Verdict::Known);
        assert_eq!(h.owner.as_ref().unwrap().vendor.as_deref(), Some("systemd"));
        assert_eq!(h.props["cgroup_filter"], "systemd IP firewall");

        let mut h = cgroup_prog(
            "cgroup_device",
            "",
            &["/kubepods.slice/kubepods-besteffort.slice/cri-containerd-0123.scope"],
        );
        apply_alone(&mut h);
        assert_eq!(h.verdict, Verdict::Known);
        assert_eq!(h.props["cgroup_filter"], "container runtime device filter");
    }

    #[test]
    fn cgroup_filters_out_of_place_stay_unexplained() {
        // Attached to the root cgroup as well as a unit
        let mut h = cgroup_prog("cgroup_skb", "sd_fw_egress", &["/system.slice/a.service", "/"]);
        apply_alone(&mut h);
        assert_eq!(h.verdict, Verdict::Unexplained);
        // systemd's name on another program type
        let mut h = cgroup_prog("cgroup_sock", "sd_fw_egress", &["/system.slice/a.service"]);
        apply_alone(&mut h);
        assert_eq!(h.verdict, Verdict::Unexplained);
        // Not attached to any cgroup
        let mut h = cgroup_prog("cgroup_skb", "sd_fw_egress", &[]);
        apply_alone(&mut h);
        assert_eq!(h.verdict, Verdict::Unexplained);
        // An unnamed device filter on a unit, not a container
        let mut h = cgroup_prog("cgroup_device", "", &["/user.slice"]);
        apply_alone(&mut h);
        assert_eq!(h.verdict, Verdict::Unexplained);
        // A process holds it
        let mut h = cgroup_prog("cgroup_skb", "sd_fw_egress", &["/system.slice/a.service"]);
        h.owner = Some(Owner { pids: vec![42], ..Default::default() });
        apply_alone(&mut h);
        assert!(!h.props.contains_key("cgroup_filter"));
    }

    #[test]
    fn unit_and_container_cgroups() {
        assert!(unit_cgroup("/system.slice/systemd-udevd.service/udev"));
        assert!(unit_cgroup("/user.slice/user-1000.slice/session-2.scope"));
        assert!(!unit_cgroup("/"));
        assert!(!unit_cgroup("/hgn"));
        assert!(container_cgroup("/system.slice/docker-0123abcd.scope"));
        assert!(container_cgroup("/kubepods/burstable/pod1/0123"));
        assert!(container_cgroup("/machine.slice/libpod-0123.scope/container"));
        assert!(!container_cgroup("/system.slice/sshd.service"));
    }
}
