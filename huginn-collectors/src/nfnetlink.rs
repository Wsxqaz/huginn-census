//! Netfilter hook table via NFNL_SUBSYS_HOOK (net/netfilter/nfnetlink_hook.c).
//!
//! Sends NFNL_MSG_HOOK_GET for each (family, hooknum) pair and parses the
//! dump response.  Returns one `Observed` per registered hook entry with the
//! function name, module name, priority, and BPF prog id when applicable.
//!
//! Requires CAP_NET_ADMIN; degrades to `Skipped` without it.
//!
//! Querying the subsystem makes the kernel auto-load `nfnetlink_hook.ko` when it
//! is built as a module, so the collector only runs if the module is already
//! loaded or built in. huginn never loads kernel modules.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::Path;
use std::sync::Mutex;

use huginn_core::{CollectError, Collector, HookClass, KernelRef, Observed, SourceGroup};
use serde_json::json;

pub struct NfnetlinkHooks;

/// Namespaces the last collect queried successfully. The memory walk sees every
/// namespace, including ones no process or mount reaches; it uses this to mark
/// which of its sightings the two views can be compared on.
pub(crate) static QUERIED_NETNS: Mutex<Option<HashSet<u64>>> = Mutex::new(None);

// ── constants ──────────────────────────────────────────────────────────────

const AF_NETLINK: libc::c_int = 16;
const NETLINK_NETFILTER: libc::c_int = 12;
const NFNL_SUBSYS_HOOK: u16 = 12;
const NFNL_MSG_HOOK_GET: u16 = 0;
const NFNETLINK_V0: u8 = 0;

// netlink message flags
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_DUMP: u16 = 0x0300; // NLM_F_ROOT | NLM_F_MATCH
const NLMSG_DONE: u16 = 3;
const NLMSG_ERROR: u16 = 2;

// nfnetlink hook attributes (nfnetlink_hook.h)
const NFNLA_HOOK_HOOKNUM: u16 = 1;
const NFNLA_HOOK_PRIORITY: u16 = 2;
const NFNLA_HOOK_DEV: u16 = 3;
const NFNLA_HOOK_FUNCTION_NAME: u16 = 4;
const NFNLA_HOOK_MODULE_NAME: u16 = 5;
const NFNLA_HOOK_CHAIN_INFO: u16 = 6;

const NFNLA_HOOK_INFO_DESC: u16 = 1;
const NFNLA_HOOK_INFO_TYPE: u16 = 2;

const NFNL_HOOK_TYPE_NFTABLES: u32 = 1;
const NFNL_HOOK_TYPE_BPF: u32 = 2;

// nfnl_hook_chain_desc_attributes
const NFNLA_CHAIN_TABLE: u16 = 1;
const NFNLA_CHAIN_FAMILY: u16 = 2;
const NFNLA_CHAIN_NAME: u16 = 3;

const NFNLA_HOOK_BPF_ID: u16 = 1;

// NFPROTO families and their hook counts
const FAMILIES: &[(u8, &str, u32)] = &[
    (2, "ipv4", 5),   // NFPROTO_IPV4,   NF_INET_* 0..4
    (10, "ipv6", 5),  // NFPROTO_IPV6
    (3, "arp", 3),    // NFPROTO_ARP,    NF_ARP_* 0..2
    (7, "bridge", 5), // NFPROTO_BRIDGE
];

const NF_INET_HOOK_NAMES: &[&str] = &[
    "pre_routing",
    "local_in",
    "forward",
    "local_out",
    "post_routing",
];
const NF_ARP_HOOK_NAMES: &[&str] = &["in", "out", "forward"];
/// NFPROTO_NETDEV hooks hang off one device each, so they are queried per device.
const NFPROTO_NETDEV: u8 = 5;
const NF_NETDEV_HOOK_NAMES: &[&str] = &["ingress", "egress"];

// ── raw netlink helpers ───────────────────────────────────────────────────

// Wire sizes (from kernel headers, all repr(C) aligned structs):
//   nlmsghdr:  u32 len, u16 type, u16 flags, u32 seq, u32 pid  → 16 bytes
//   nfgenmsg:  u8 family, u8 version, u16 res_id               →  4 bytes
//   nlattr:    u16 nla_len, u16 nla_type                        →  4 bytes
const NLMSG_HDRLEN: usize = 16;
const NFGENMSG_LEN: usize = 4;
const NLA_HDRLEN: usize = 4;

fn nl_align(n: usize) -> usize {
    (n + 3) & !3
}

/// Build a NFNL_MSG_HOOK_GET NLM_F_DUMP request for (family, hooknum), and for
/// netdev hooks the device.
fn build_hook_get(family: u8, hooknum: u32, dev: Option<&str>, seq: u32) -> Vec<u8> {
    // NLA: NFNLA_HOOK_HOOKNUM = BE32
    let hooknum_be = hooknum.to_be();
    let nla_payload = hooknum_be.to_ne_bytes(); // already BE
    let nla_len = (NLA_HDRLEN + nla_payload.len()) as u16;
    let nla_padded = nl_align(nla_payload.len());
    // NLA: NFNLA_HOOK_DEV = NUL-terminated name
    let dev_payload: Option<Vec<u8>> = dev.map(|d| [d.as_bytes(), &[0]].concat());
    let dev_len = dev_payload
        .as_ref()
        .map_or(0, |p| NLA_HDRLEN + nl_align(p.len()));

    let msg_len = NLMSG_HDRLEN + NFGENMSG_LEN + NLA_HDRLEN + nla_padded + dev_len;
    let msg_type = (NFNL_SUBSYS_HOOK << 8) | NFNL_MSG_HOOK_GET;

    let mut buf = vec![0u8; msg_len];
    // nlmsghdr
    buf[0..4].copy_from_slice(&(msg_len as u32).to_ne_bytes());
    buf[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    buf[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    buf[8..12].copy_from_slice(&seq.to_ne_bytes());
    buf[12..16].copy_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid = 0 → kernel
    // nfgenmsg
    buf[NLMSG_HDRLEN] = family;
    buf[NLMSG_HDRLEN + 1] = NFNETLINK_V0;
    buf[NLMSG_HDRLEN + 2] = 0; // res_id hi
    buf[NLMSG_HDRLEN + 3] = 0; // res_id lo
    // nla
    let nla_off = NLMSG_HDRLEN + NFGENMSG_LEN;
    buf[nla_off..nla_off + 2].copy_from_slice(&nla_len.to_ne_bytes());
    buf[nla_off + 2..nla_off + 4].copy_from_slice(&NFNLA_HOOK_HOOKNUM.to_ne_bytes());
    buf[nla_off + 4..nla_off + 4 + nla_payload.len()].copy_from_slice(&nla_payload);
    if let Some(p) = dev_payload {
        let off = nla_off + NLA_HDRLEN + nla_padded;
        buf[off..off + 2].copy_from_slice(&((NLA_HDRLEN + p.len()) as u16).to_ne_bytes());
        buf[off + 2..off + 4].copy_from_slice(&NFNLA_HOOK_DEV.to_ne_bytes());
        buf[off + 4..off + 4 + p.len()].copy_from_slice(&p);
    }
    buf
}

/// Open a NETLINK_NETFILTER socket, return fd.
fn nl_open() -> io::Result<RawFd> {
    let fd = unsafe {
        libc::socket(
            AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            NETLINK_NETFILTER,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // bind to pid 0 (kernel chooses)
    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = AF_NETLINK as u16;
    let r = unsafe {
        libc::bind(
            fd,
            &sa as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as u32,
        )
    };
    if r < 0 {
        unsafe { libc::close(fd) };
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

fn nl_send(fd: RawFd, msg: &[u8]) -> io::Result<()> {
    let r = unsafe { libc::send(fd, msg.as_ptr() as *const _, msg.len(), 0) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Receive all netlink messages for `seq` until NLMSG_DONE.
/// Returns raw message bytes of every non-DONE, non-ERROR message.
fn nl_recv_dump(fd: RawFd, seq: u32) -> io::Result<Vec<Vec<u8>>> {
    let mut all = Vec::new();
    let mut buf = vec![0u8; 65536];
    loop {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut _, buf.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = n as usize;
        let mut off = 0usize;
        while off + NLMSG_HDRLEN <= n {
            let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
            let typ = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
            if len < NLMSG_HDRLEN || off + len > n {
                break;
            }
            let msg_seq = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap());
            if msg_seq == seq {
                match typ {
                    NLMSG_DONE => return Ok(all),
                    NLMSG_ERROR => {
                        // errno is at bytes [NLMSG_HDRLEN..NLMSG_HDRLEN+4]
                        let errno = if off + NLMSG_HDRLEN + 4 <= n {
                            i32::from_ne_bytes(
                                buf[off + NLMSG_HDRLEN..off + NLMSG_HDRLEN + 4]
                                    .try_into()
                                    .unwrap(),
                            )
                        } else {
                            -1
                        };
                        // ENOENT = no entries for this (family, hook) — not an error.
                        if errno == -(libc::ENOENT) {
                            return Ok(all);
                        }
                        return Err(io::Error::from_raw_os_error(-errno));
                    }
                    _ => {
                        all.push(buf[off..off + len].to_vec());
                    }
                }
            }
            off += nl_align(len);
        }
    }
}

// ── NLA parser ────────────────────────────────────────────────────────────

struct NlaIter<'a> {
    buf: &'a [u8],
    off: usize,
}

impl<'a> NlaIter<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, off: 0 }
    }
}

impl<'a> Iterator for NlaIter<'a> {
    type Item = (u16, &'a [u8]); // (nla_type, value bytes)

    fn next(&mut self) -> Option<Self::Item> {
        if self.off + NLA_HDRLEN > self.buf.len() {
            return None;
        }
        let nla_len =
            u16::from_ne_bytes(self.buf[self.off..self.off + 2].try_into().unwrap()) as usize;
        let nla_type = u16::from_ne_bytes(self.buf[self.off + 2..self.off + 4].try_into().unwrap());
        if nla_len < NLA_HDRLEN || self.off + nla_len > self.buf.len() {
            return None;
        }
        let value = &self.buf[self.off + NLA_HDRLEN..self.off + nla_len];
        self.off += nl_align(nla_len);
        Some((nla_type & 0x1FFF, value)) // mask off NLA_F_NESTED etc.
    }
}

fn nla_str(value: &[u8]) -> String {
    // NUL-terminated string
    let end = value.iter().position(|&b| b == 0).unwrap_or(value.len());
    String::from_utf8_lossy(&value[..end]).into_owned()
}

fn nla_be32(value: &[u8]) -> Option<u32> {
    if value.len() >= 4 {
        Some(u32::from_be_bytes(value[..4].try_into().unwrap()))
    } else {
        None
    }
}

/// The chain's table family; accept a u8 or a big-endian u32 encoding.
fn nla_family(value: &[u8]) -> Option<u32> {
    match value.len() {
        1..=3 => Some(u32::from(value[0])),
        _ => nla_be32(value),
    }
}

/// Table family as nft spells it (`nft list chain inet t c`).
pub(crate) fn nft_family_name(nfproto: u32) -> String {
    match nfproto {
        1 => "inet".into(),
        2 => "ip".into(),
        3 => "arp".into(),
        5 => "netdev".into(),
        7 => "bridge".into(),
        10 => "ip6".into(),
        n => n.to_string(),
    }
}

/// The identity a netfilter hook entry is merged and diffed on.
/// `netns` is `None` for the host namespace.
fn hook_key(entry: &HookEntry, query_family: &str, netns: Option<u64>) -> KernelRef {
    if let Some(id) = entry.bpf_prog_id {
        return KernelRef::Other(format!("nf_bpf:{id}"));
    }
    if entry.chain_type == Some(NFNL_HOOK_TYPE_NFTABLES)
        && let (Some(table), Some(chain)) = (&entry.chain_table, &entry.chain_name)
    {
        let family = entry
            .chain_family
            .map(nft_family_name)
            .unwrap_or_else(|| query_family.to_string());
        return KernelRef::NftChain {
            netns,
            family,
            table: table.clone(),
            chain: chain.clone(),
        };
    }
    let function = entry.function_name.clone().unwrap_or_default();
    KernelRef::Function(match &entry.module_name {
        Some(m) if !m.is_empty() => format!("{function} [{m}]"),
        _ => function,
    })
}

// ── parse one HOOK_GET response message ──────────────────────────────────

#[derive(Default)]
struct HookEntry {
    hooknum: Option<u32>,
    priority: Option<i32>,
    function_name: Option<String>,
    module_name: Option<String>,
    bpf_prog_id: Option<u32>,
    chain_type: Option<u32>,
    chain_family: Option<u32>,
    chain_table: Option<String>,
    chain_name: Option<String>,
}

fn parse_hook_msg(msg: &[u8], _family: u8) -> Option<HookEntry> {
    // Skip nlmsghdr + nfgenmsg
    let payload_off = NLMSG_HDRLEN + NFGENMSG_LEN;
    if msg.len() < payload_off {
        return None;
    }

    let mut entry = HookEntry::default();
    for (typ, val) in NlaIter::new(&msg[payload_off..]) {
        match typ {
            NFNLA_HOOK_HOOKNUM => entry.hooknum = nla_be32(val),
            NFNLA_HOOK_PRIORITY => entry.priority = nla_be32(val).map(|v| v as i32),
            NFNLA_HOOK_FUNCTION_NAME => entry.function_name = Some(nla_str(val)),
            NFNLA_HOOK_MODULE_NAME => entry.module_name = Some(nla_str(val)),
            NFNLA_HOOK_CHAIN_INFO => {
                // Nested: NFNLA_HOOK_INFO_TYPE + NFNLA_HOOK_INFO_DESC
                let mut info_type: Option<u32> = None;
                let mut desc_bytes: Option<&[u8]> = None;
                for (ityp, ival) in NlaIter::new(val) {
                    match ityp {
                        NFNLA_HOOK_INFO_TYPE => info_type = nla_be32(ival),
                        NFNLA_HOOK_INFO_DESC => desc_bytes = Some(ival),
                        _ => {}
                    }
                }
                entry.chain_type = info_type;
                if let (Some(NFNL_HOOK_TYPE_BPF), Some(desc)) = (info_type, desc_bytes) {
                    // desc contains NFNLA_HOOK_BPF_ID
                    for (dtyp, dval) in NlaIter::new(desc) {
                        if dtyp == NFNLA_HOOK_BPF_ID {
                            entry.bpf_prog_id = nla_be32(dval);
                        }
                    }
                } else if let Some(desc) = desc_bytes {
                    for (dtyp, dval) in NlaIter::new(desc) {
                        match dtyp {
                            NFNLA_CHAIN_TABLE => entry.chain_table = Some(nla_str(dval)),
                            NFNLA_CHAIN_FAMILY => entry.chain_family = nla_family(dval),
                            NFNLA_CHAIN_NAME => entry.chain_name = Some(nla_str(dval)),
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if entry.function_name.is_some() || entry.hooknum.is_some() {
        Some(entry)
    } else {
        None
    }
}

pub(crate) fn hooknum_name(family_name: &str, hooknum: u32) -> String {
    let names = match family_name {
        "arp" => NF_ARP_HOOK_NAMES,
        "netdev" => NF_NETDEV_HOOK_NAMES,
        _ => NF_INET_HOOK_NAMES,
    };
    names
        .get(hooknum as usize)
        .map(|s| s.to_string())
        .unwrap_or_else(|| hooknum.to_string())
}

// ── availability ──────────────────────────────────────────────────────────

#[derive(Debug, PartialEq)]
enum Subsystem {
    Present,
    NotLoaded,
    NotBuilt,
}

fn hook_subsystem() -> Subsystem {
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let dir = format!("/lib/modules/{}", release.trim());
    subsystem_state(
        Path::new("/sys/module/nfnetlink_hook").exists(),
        fs::read_to_string(format!("{dir}/modules.builtin"))
            .ok()
            .as_deref(),
        fs::read_to_string(format!("{dir}/modules.dep"))
            .ok()
            .as_deref(),
    )
}

/// Present only when the kernel can answer without loading anything. With no module
/// index to consult, assume it is merely not loaded rather than claim it is absent.
fn subsystem_state(loaded: bool, builtin: Option<&str>, dep: Option<&str>) -> Subsystem {
    let lists = |idx: &str| idx.lines().any(|l| l.contains("/nfnetlink_hook.ko"));
    if loaded || builtin.is_some_and(lists) {
        return Subsystem::Present;
    }
    match (builtin, dep) {
        (Some(_), Some(dep)) if !lists(dep) => Subsystem::NotBuilt,
        _ => Subsystem::NotLoaded,
    }
}

// ── Collector impl ────────────────────────────────────────────────────────

impl Collector for NfnetlinkHooks {
    fn name(&self) -> &'static str {
        "nfnetlink_hooks"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::Other
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        self.collect_with_gaps().map(|(observed, _)| observed)
    }

    fn collect_with_gaps(&self) -> Result<(Vec<Observed>, Vec<String>), CollectError> {
        match hook_subsystem() {
            Subsystem::Present => {}
            Subsystem::NotLoaded => {
                return Err(CollectError::Skipped(
                    "nfnetlink_hooks: nfnetlink_hook module not loaded and huginn does not \
                     load modules (run `modprobe nfnetlink_hook` to include netfilter hooks)"
                        .into(),
                ));
            }
            Subsystem::NotBuilt => {
                return Err(CollectError::Skipped(
                    "nfnetlink_hooks: kernel has no nfnetlink hook subsystem \
                     (CONFIG_NETFILTER_NETLINK_HOOK not built)"
                        .into(),
                ));
            }
        }

        let host = fs::metadata("/proc/1/ns/net").map(|m| m.ino()).ok();
        let namespaces = enumerate_netns(host);
        if namespaces.is_empty() {
            return Err(CollectError::Skipped(
                "nfnetlink_hooks: could not open any network namespace".into(),
            ));
        }

        let mut out = Vec::new();
        let mut gaps = Vec::new();
        let mut answered = false;
        let mut queried = HashSet::new();
        for ns in &namespaces {
            let label = format!("netns {} ({})", ns.ino, ns.source);
            // setns() moves only the calling thread, so each namespace gets its own thread
            // and huginn's main thread never leaves its namespace.
            let dump = std::thread::scope(|s| {
                s.spawn(|| {
                    if unsafe { libc::setns(ns.file.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                        return Err(DumpError::Other(format!(
                            "setns: {}",
                            io::Error::last_os_error()
                        )));
                    }
                    dump_current_netns()
                })
                .join()
                .unwrap_or_else(|_| Err(DumpError::Other("query thread panicked".into())))
            });
            match dump {
                Ok(d) => {
                    answered |= d.answered > 0;
                    if d.gaps.is_empty() {
                        queried.insert(ns.ino);
                    }
                    gaps.extend(d.gaps.into_iter().map(|g| format!("{label}: {g}")));
                    let is_host = Some(ns.ino) == host;
                    out.extend(d.entries.into_iter().map(|e| e.observe(ns, is_host)));
                }
                Err(DumpError::Permission(why)) => {
                    return Err(CollectError::Skipped(format!("nfnetlink_hooks: {why}")));
                }
                Err(DumpError::Other(why)) => gaps.push(format!("{label}: {why}")),
            }
        }

        if !answered {
            return Err(CollectError::Skipped(format!(
                "nfnetlink_hooks: every query failed: {}",
                gaps.join("; ")
            )));
        }
        *QUERIED_NETNS.lock().unwrap_or_else(|e| e.into_inner()) = Some(queried);
        Ok((out, gaps))
    }
}

// ── network namespaces ────────────────────────────────────────────────────

/// One network namespace, held open so it cannot disappear while it is queried.
struct NetNs {
    ino: u64,
    file: File,
    /// How it was reached, e.g. `pid 812` or `/run/netns/blue`, for `explain`.
    source: String,
}

/// Bind-mount directories used by `ip netns` and container runtimes. A namespace can
/// live here with no process inside it.
const NETNS_DIRS: &[&str] = &["/run/netns", "/var/run/netns", "/run/docker/netns"];

/// Every network namespace reachable from userspace: through a process, an open
/// namespace fd, or a bind mount. The host namespace comes first.
fn enumerate_netns(host: Option<u64>) -> Vec<NetNs> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut add = |path: &Path, source: String| {
        if let Ok(file) = File::open(path)
            && let Ok(meta) = file.metadata()
            && seen.insert(meta.ino())
        {
            out.push(NetNs {
                ino: meta.ino(),
                file,
                source,
            });
        }
    };

    let pids = fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()));
    for pid in pids {
        add(
            Path::new(&format!("/proc/{pid}/ns/net")),
            format!("pid {pid}"),
        );
        let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let is_netns =
                fs::read_link(fd.path()).is_ok_and(|t| t.to_string_lossy().starts_with("net:["));
            if is_netns {
                add(
                    &fd.path(),
                    format!("pid {pid} fd {}", fd.file_name().to_string_lossy()),
                );
            }
        }
    }
    for dir in NETNS_DIRS {
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            add(&entry.path(), entry.path().display().to_string());
        }
    }

    out.sort_by_key(|ns| (Some(ns.ino) != host, ns.ino));
    out
}

// ── one namespace's hook table ────────────────────────────────────────────

enum DumpError {
    /// Missing privilege applies to every namespace, so it ends the collector.
    Permission(String),
    Other(String),
}

struct NsDump {
    entries: Vec<FoundHook>,
    gaps: Vec<String>,
    answered: usize,
}

struct FoundHook {
    entry: HookEntry,
    family_name: &'static str,
    hooknum: u32,
    hook_name: String,
    /// The device of a netdev hook.
    dev: Option<String>,
}

impl FoundHook {
    fn observe(self, ns: &NetNs, is_host: bool) -> Observed {
        let FoundHook {
            entry,
            family_name,
            hooknum,
            hook_name,
            dev,
        } = self;
        let mut attach_point = format!("{family_name}/{hook_name}");
        if let Some(d) = &dev {
            attach_point = format!("{attach_point} dev {d}");
        }
        if !is_host {
            attach_point = format!("netns:{} {attach_point}", ns.ino);
        }
        Observed {
            class: HookClass::Netfilter,
            kernel_ref: hook_key(&entry, family_name, (!is_host).then_some(ns.ino)),
            attach_point: Some(attach_point),
            raw: json!({
                "netns":           ns.ino,
                "netns_source":    ns.source,
                "host_netns":      is_host,
                "family":          family_name,
                "hooknum":         hooknum,
                "hook_name":       hook_name,
                "dev":             dev,
                "priority":        entry.priority,
                "function_name":   entry.function_name,
                "module_name":     entry.module_name,
                "chain_type":      entry.chain_type,
                "chain_family":    entry.chain_family.map(nft_family_name),
                "chain_table":     entry.chain_table,
                "chain_name":      entry.chain_name,
                "bpf_prog_id":     entry.bpf_prog_id,
            }),
        }
    }
}

/// Dump every (family, hook) table of the calling thread's network namespace.
fn dump_current_netns() -> Result<NsDump, DumpError> {
    let fd = match nl_open() {
        Ok(f) => f,
        Err(e) if e.raw_os_error() == Some(libc::EPERM) => {
            return Err(DumpError::Permission("EPERM (need CAP_NET_ADMIN)".into()));
        }
        Err(e) => return Err(DumpError::Other(format!("socket: {e}"))),
    };

    let mut dump = NsDump {
        entries: Vec::new(),
        gaps: Vec::new(),
        answered: 0,
    };
    let mut seq: u32 = 1;
    for &(family, family_name, hook_count) in FAMILIES {
        for hooknum in 0..hook_count {
            let query = format!("{family_name}/{}", hooknum_name(family_name, hooknum));
            let msg = build_hook_get(family, hooknum, None, seq);
            let result = nl_send(fd, &msg).and_then(|()| nl_recv_dump(fd, seq));
            seq += 1;
            let msgs = match result {
                Ok(m) => m,
                Err(e) if matches!(e.raw_os_error(), Some(libc::EPERM | libc::EACCES)) => {
                    unsafe { libc::close(fd) };
                    return Err(DumpError::Permission(
                        "EPERM on query (need CAP_NET_ADMIN)".into(),
                    ));
                }
                // The kernel can reject one (family, hook) pair and still answer the
                // rest; keep the rest and report the hole.
                Err(e) => {
                    dump.gaps.push(format!("{query}: {e}"));
                    continue;
                }
            };
            dump.answered += 1;
            for raw_msg in &msgs {
                let Some(entry) = parse_hook_msg(raw_msg, family) else {
                    continue;
                };
                let hook_name = entry
                    .hooknum
                    .map(|n| hooknum_name(family_name, n))
                    .unwrap_or_else(|| hooknum.to_string());
                dump.entries.push(FoundHook {
                    entry,
                    family_name,
                    hooknum,
                    hook_name,
                    dev: None,
                });
            }
        }
    }
    for dev in interface_names() {
        for (hooknum, hook_name) in NF_NETDEV_HOOK_NAMES.iter().enumerate() {
            let query = format!("netdev/{hook_name} dev {dev}");
            let msg = build_hook_get(NFPROTO_NETDEV, hooknum as u32, Some(&dev), seq);
            let result = nl_send(fd, &msg).and_then(|()| nl_recv_dump(fd, seq));
            seq += 1;
            let msgs = match result {
                Ok(m) => m,
                Err(e) if matches!(e.raw_os_error(), Some(libc::EPERM | libc::EACCES)) => {
                    unsafe { libc::close(fd) };
                    return Err(DumpError::Permission(
                        "EPERM on query (need CAP_NET_ADMIN)".into(),
                    ));
                }
                // No ingress/egress support in this kernel, or the device just went.
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::EOPNOTSUPP | libc::EPROTONOSUPPORT | libc::ENODEV)
                    ) =>
                {
                    continue;
                }
                Err(e) => {
                    dump.gaps.push(format!("{query}: {e}"));
                    continue;
                }
            };
            dump.answered += 1;
            for raw_msg in &msgs {
                let Some(entry) = parse_hook_msg(raw_msg, NFPROTO_NETDEV) else {
                    continue;
                };
                dump.entries.push(FoundHook {
                    entry,
                    family_name: "netdev",
                    hooknum: hooknum as u32,
                    hook_name: hook_name.to_string(),
                    dev: Some(dev.clone()),
                });
            }
        }
    }
    unsafe { libc::close(fd) };
    Ok(dump)
}

/// Interface names in the calling thread's network namespace.
fn interface_names() -> Vec<String> {
    let mut out = Vec::new();
    let list = unsafe { libc::if_nameindex() };
    if list.is_null() {
        return out;
    }
    let mut p = list;
    unsafe {
        while (*p).if_index != 0 && !(*p).if_name.is_null() {
            out.push(
                std::ffi::CStr::from_ptr((*p).if_name)
                    .to_string_lossy()
                    .into_owned(),
            );
            p = p.add(1);
        }
        libc::if_freenameindex(list);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netdev_query_carries_the_device() {
        let msg = build_hook_get(NFPROTO_NETDEV, 1, Some("eth0"), 7);
        // hooknum NLA, then NFNLA_HOOK_DEV "eth0\0" padded to 8.
        let dev = NLMSG_HDRLEN + NFGENMSG_LEN + NLA_HDRLEN + 4;
        assert_eq!(msg.len(), dev + NLA_HDRLEN + 8);
        assert_eq!(u16::from_ne_bytes([msg[dev], msg[dev + 1]]), 9);
        assert_eq!(
            u16::from_ne_bytes([msg[dev + 2], msg[dev + 3]]),
            NFNLA_HOOK_DEV
        );
        assert_eq!(&msg[dev + 4..dev + 9], b"eth0\0");
        assert_eq!(hooknum_name("netdev", 1), "egress");
    }

    #[test]
    fn hook_get_message_length() {
        // nlmsg_len should equal NLMSG_HDRLEN + NFGENMSG_LEN + NLA_HDRLEN + 4
        let msg = build_hook_get(2, 0, None, 1);
        let expected = NLMSG_HDRLEN + NFGENMSG_LEN + NLA_HDRLEN + 4;
        assert_eq!(msg.len(), expected);
        // nlmsg_len field
        let len = u32::from_ne_bytes(msg[0..4].try_into().unwrap()) as usize;
        assert_eq!(len, expected);
        // family byte
        assert_eq!(msg[NLMSG_HDRLEN], 2u8);
        // hooknum NLA (hooknum=0 → big-endian 0x00000000)
        assert_eq!(
            &msg[NLMSG_HDRLEN + NFGENMSG_LEN + NLA_HDRLEN..],
            &[0u8, 0, 0, 0]
        );
    }

    #[test]
    fn hooknum_names() {
        assert_eq!(hooknum_name("ipv4", 0), "pre_routing");
        assert_eq!(hooknum_name("ipv4", 2), "forward");
        assert_eq!(hooknum_name("arp", 1), "out");
        assert_eq!(hooknum_name("bridge", 99), "99");
    }

    fn nla(typ: u16, payload: &[u8]) -> Vec<u8> {
        let mut v = ((NLA_HDRLEN + payload.len()) as u16).to_ne_bytes().to_vec();
        v.extend(typ.to_ne_bytes());
        v.extend(payload);
        v.resize(nl_align(v.len()), 0);
        v
    }

    fn hook_msg(attrs: &[Vec<u8>]) -> Vec<u8> {
        let mut m = vec![0u8; NLMSG_HDRLEN + NFGENMSG_LEN];
        m.extend(attrs.concat());
        m
    }

    fn nft_chain(table: &str, family: u8, chain: &str) -> Vec<u8> {
        let desc = [
            nla(NFNLA_CHAIN_TABLE, format!("{table}\0").as_bytes()),
            nla(NFNLA_CHAIN_FAMILY, &[family]),
            nla(NFNLA_CHAIN_NAME, format!("{chain}\0").as_bytes()),
        ]
        .concat();
        let info = [
            nla(NFNLA_HOOK_INFO_DESC | 0x8000, &desc),
            nla(NFNLA_HOOK_INFO_TYPE, &NFNL_HOOK_TYPE_NFTABLES.to_be_bytes()),
        ]
        .concat();
        hook_msg(&[
            nla(NFNLA_HOOK_HOOKNUM, &1u32.to_be_bytes()),
            nla(NFNLA_HOOK_PRIORITY, &0i32.to_be_bytes()),
            nla(NFNLA_HOOK_FUNCTION_NAME, b"nft_do_chain_inet\0"),
            nla(NFNLA_HOOK_CHAIN_INFO | 0x8000, &info),
        ])
    }

    #[test]
    fn nft_chains_keyed_by_family_table_chain() {
        let a = parse_hook_msg(&nft_chain("hgn", 1, "input"), 2).unwrap();
        let b = parse_hook_msg(&nft_chain("other", 1, "input"), 2).unwrap();
        let expected = KernelRef::NftChain {
            netns: Some(7),
            family: "inet".into(),
            table: "hgn".into(),
            chain: "input".into(),
        };
        assert_eq!(hook_key(&a, "ipv4", Some(7)), expected);
        assert_ne!(hook_key(&a, "ipv4", Some(7)), hook_key(&b, "ipv4", Some(7)));
        // The same chain name in another namespace is a different chain.
        assert_ne!(hook_key(&a, "ipv4", Some(7)), hook_key(&a, "ipv4", None));
        assert_eq!(a.priority, Some(0));
    }

    #[test]
    fn native_hook_keyed_by_function_and_module() {
        let selinux = hook_msg(&[
            nla(NFNLA_HOOK_HOOKNUM, &2u32.to_be_bytes()),
            nla(NFNLA_HOOK_PRIORITY, &(-225i32).to_be_bytes()),
            nla(NFNLA_HOOK_FUNCTION_NAME, b"selinux_ip_forward\0"),
        ]);
        let e = parse_hook_msg(&selinux, 2).unwrap();
        assert_eq!(e.priority, Some(-225));
        assert_eq!(
            hook_key(&e, "ipv4", Some(7)),
            KernelRef::Function("selinux_ip_forward".into())
        );

        let conntrack = hook_msg(&[
            nla(NFNLA_HOOK_HOOKNUM, &0u32.to_be_bytes()),
            nla(NFNLA_HOOK_FUNCTION_NAME, b"ipv4_conntrack_in\0"),
            nla(NFNLA_HOOK_MODULE_NAME, b"nf_conntrack\0"),
        ]);
        let e = parse_hook_msg(&conntrack, 2).unwrap();
        assert_eq!(
            hook_key(&e, "ipv4", Some(7)),
            KernelRef::Function("ipv4_conntrack_in [nf_conntrack]".into())
        );
    }

    #[test]
    fn native_hooks_merge_across_namespaces() {
        let msg = hook_msg(&[
            nla(NFNLA_HOOK_HOOKNUM, &2u32.to_be_bytes()),
            nla(NFNLA_HOOK_FUNCTION_NAME, b"selinux_ip_forward\0"),
        ]);
        let e = parse_hook_msg(&msg, 2).unwrap();
        assert_eq!(hook_key(&e, "ipv4", Some(7)), hook_key(&e, "ipv4", None));
    }

    #[test]
    fn enumerates_own_namespace_first_when_host() {
        let own = fs::metadata("/proc/self/ns/net").unwrap().ino();
        let found = enumerate_netns(Some(own));
        assert_eq!(found.first().map(|ns| ns.ino), Some(own));
        let mut inos: Vec<_> = found.iter().map(|ns| ns.ino).collect();
        inos.dedup();
        assert_eq!(inos.len(), found.len(), "namespaces must be unique");
    }

    #[test]
    fn subsystem_detection() {
        let dep =
            "kernel/net/netfilter/nfnetlink_hook.ko.xz: kernel/net/netfilter/nfnetlink.ko.xz\n";
        let builtin = "kernel/net/netfilter/nfnetlink_hook.ko\n";
        assert_eq!(
            subsystem_state(true, Some(""), Some("")),
            Subsystem::Present
        );
        assert_eq!(
            subsystem_state(false, Some(builtin), Some("")),
            Subsystem::Present
        );
        assert_eq!(
            subsystem_state(false, Some(""), Some(dep)),
            Subsystem::NotLoaded
        );
        assert_eq!(
            subsystem_state(false, Some(""), Some("")),
            Subsystem::NotBuilt
        );
        assert_eq!(subsystem_state(false, None, None), Subsystem::NotLoaded);
    }

    #[test]
    fn collects_or_skips() {
        // As non-root: socket may open but EPERM on send/recv → Skipped.
        // As root: socket opens and we iterate hooks.
        match NfnetlinkHooks.collect() {
            Ok(_) => {}
            Err(CollectError::Skipped(_)) => {}
            Err(CollectError::Failed(e)) => panic!("unexpected Failed: {e}"),
        }
    }
}
