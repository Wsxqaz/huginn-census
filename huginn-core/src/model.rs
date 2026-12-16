use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// What kind of kernel hook this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookClass {
    BpfProg,
    BpfLink,
    KernelModule,
    Ftrace,
    Livepatch,
    Kprobe,
    Uprobe,
    Tracepoint,
    Lsm,
    Notifier,
    Netfilter,
    BpfLsm,
    Audit,
    Fanotify,
    /// A core-kernel function whose entry transfers control into module or
    /// unbacked memory without any hook API recording it.
    InlineHook,
}

/// The kernel structure a source reads. Sources in the same group share one point of
/// failure, so they count as one source when deciding whether views agree.
/// The variants below say which structure each group reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SourceGroup {
    /// `prog_idr` / `link_idr`: GET_NEXT_ID, iter/bpf_prog, bpftool.
    A,
    /// `bpf_kallsyms` list: /proc/kallsyms `[bpf]` symbols, iter/ksym.
    B,
    /// Per-process fd tables: /proc/*/fdinfo, bpffs pins.
    C,
    /// Load-time events: BPF LSM ledger, PERF_RECORD_BPF_EVENT.
    D,
    /// Attach sites: enabled_functions direct calls, trampoline images.
    E,
    /// Sources for non-BPF hook classes that have no cross-check yet.
    Other,
}

/// Identity of the kernel object a hook refers to. Observations of the same object
/// from different sources are merged on this key.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum KernelRef {
    /// BPF program, keyed by its 8-byte tag (hex). The tag is the one key visible in
    /// groups A, B and C; IDs are not visible in B.
    ///
    /// The tag identifies the program's code, not one loaded instance: identical programs
    /// (e.g. systemd's per-cgroup filters) share a tag, so one hook can stand for several
    /// instances, one observation each. Cross-source checks must compare instance counts
    /// per group, not just presence.
    BpfProgTag(String),
    BpfLinkId(u32),
    Module(String),
    /// A patched or probed kernel function, as `symbol` or `symbol [module]`.
    /// enabled_functions does not print addresses, so the symbol is the key.
    Function(String),
    /// An nftables base chain, named as nft names it (`inet hgn input`). Every chain
    /// runs through the same `nft_do_chain_*` function, so the function cannot be the key,
    /// and a container's chain must not merge with the host's chain of the same name.
    NftChain {
        /// Inode of the chain's network namespace; `None` for the host (initial)
        /// namespace, whose inode is only a fixed value on newer kernels.
        netns: Option<u64>,
        family: String,
        table: String,
        chain: String,
    },
    /// Anything without a better identity, e.g. a tracefs event `group/event`.
    Other(String),
}

/// One source's sighting of a kernel object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Observation {
    pub source: String,
    pub group: SourceGroup,
    /// Source-specific detail, kept verbatim for `explain`.
    pub raw: serde_json::Value,
}

/// Who holds or loaded a hook.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Owner {
    pub pids: Vec<u32>,
    pub exe: Option<String>,
    pub exe_sha256: Option<String>,
    pub package: Option<String>,
    pub vendor: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Matches a catalog entry.
    Known,
    /// Owned by an installed package, but no catalog entry.
    Explained,
    /// No living owner, or an owner that is not from any package.
    Unexplained,
    /// Seen by some independent sources but not others. Overrides every other verdict.
    Inconsistent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "flag", content = "detail", rename_all = "snake_case")]
pub enum Flag {
    RiskyHelper(String),
    HidingTarget(String),
    UnsignedModule,
    OutOfTree,
    Orphan,
    DeletedExe,
    MemfdExe,
    NotFiring,
    /// The hook calls code nothing the kernel lists accounts for: memory of a
    /// module hidden from the module list, or memory no module or symbol covers
    /// at all. Code of a listed module that kallsyms has no symbol for (a
    /// stripped symbol table) is backed by that module.
    UnbackedCode(String),
    /// Registered, but its attach site is not patched into kernel code, so it
    /// doesn't run: a kill switch is off, or the patch was removed underneath it.
    Unpatched(String),
    /// Registered and patched in, but the kernel never calls it: a BPF LSM
    /// program while the BPF LSM isn't one of the active LSMs, or while the
    /// LSM hook tables hold no active bpf entry for its hook; a uprobe on a
    /// file nothing maps or can map again; a cgroup program with no process
    /// in its cgroup or below.
    Unreachable(String),
    /// Attached to a cgroup, but for some of the processes it covers another
    /// program attached below replaces it (`BPF_F_ALLOW_OVERRIDE`), so it
    /// doesn't run for them.
    Shadowed(String),
    /// A process other than the program's owner, and not from the owner's
    /// package, holds one of the program's maps, and can rewrite what the
    /// program reads from it.
    ForeignMapHolder(String),
}

/// A kernel hook with every observation of it and the conclusions drawn.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hook {
    pub id: String,
    pub class: HookClass,
    pub kernel_ref: KernelRef,
    pub attach_point: Option<String>,
    pub observations: Vec<Observation>,
    pub owner: Option<Owner>,
    pub props: BTreeMap<String, serde_json::Value>,
    pub verdict: Verdict,
    pub flags: Vec<Flag>,
}

impl Hook {
    /// Distinct source groups that saw this hook.
    pub fn groups(&self) -> Vec<SourceGroup> {
        let mut groups: Vec<_> = self.observations.iter().map(|o| o.group).collect();
        groups.sort();
        groups.dedup();
        groups
    }
}
