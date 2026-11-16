//! Netfilter hooks, from each network namespace's hook tables in kernel memory.
//!
//! Every `struct net` on `net_namespace_list` holds one `nf_hook_entries` table
//! per (family, hook): `net->nf.hooks_ipv4[NF_INET_LOCAL_IN]` and so on. A table
//! is an array of `{hook, priv}` pairs, the functions the packet path actually
//! calls, followed by an array of pointers to the `nf_hook_ops` each pair came
//! from. `nfnetlink_hook` dumps the same tables through netlink, but only for
//! namespaces a process can enter and only on kernels built with it; this walk
//! covers every namespace and needs neither.
//!
//! Each entry is keyed the way `nfnetlink_hooks` keys it, so both views merge:
//! nft base chains by namespace/family/table/chain (the chain's names are read
//! through `ops->priv` with nf_tables' module BTF), BPF netfilter programs by
//! program id, and everything else by the function `ops->hook` names. The
//! function in the entry itself is recorded too: an entry whose function differs
//! from its ops has been patched in place.
//!
//! Netdev ingress/egress hooks live on each `net_device` (`nf_hooks_ingress`,
//! `nf_hooks_egress`), found through the namespace's `dev_base_head` list; they
//! are recorded with family `netdev` and the device name, as `nfnetlink_hooks`
//! reports them.

use huginn_core::{CollectError, Collector, HookClass, KernelRef, Observed, SourceGroup};
use serde_json::json;

use super::btf::BtfError;
use super::{CodeRef, Kmem};
use crate::nfnetlink::{QUERIED_NETNS, hooknum_name, nft_family_name};

const MAX_ENTRIES: u64 = 4096;
const MAX_DEVICES: usize = 65536;

/// (family name as nfnetlink_hooks prints it, `netns_nf` member).
const TABLES: &[(&str, &str)] = &[
    ("ipv4", "hooks_ipv4"),
    ("ipv6", "hooks_ipv6"),
    ("arp", "hooks_arp"),
    ("bridge", "hooks_bridge"),
];

/// (byte offset, bit shift, bit width) of a possibly-bitfield member.
type Field = (u64, u32, u32);

struct Layout {
    /// (family, offset of the pointer array in `struct net`, hook count).
    tables: Vec<(&'static str, u64, u32)>,
    num_entries: u64,
    hooks: u64,
    entry_size: u64,
    entry_hook: u64,
    entry_priv: u64,
    ops_hook: u64,
    ops_priv: u64,
    ops_pf: Field,
    ops_type: Option<Field>,
    ops_hooknum: u64,
    ops_priority: u64,
    op_nf_tables: Option<i64>,
    op_bpf: Option<i64>,
    netdev: Option<NetdevLayout>,
}

struct NetdevLayout {
    dev_base_head: u64,
    dev_list: u64,
    name: u64,
    name_len: usize,
    /// (hooknum, offset of the table pointer): ingress 0, egress 1.
    tables: Vec<(u32, u64)>,
}

fn netdev_layout(k: &Kmem) -> Option<NetdevLayout> {
    let b = &k.btf;
    // Each exists only with CONFIG_NETFILTER_INGRESS / _EGRESS.
    let tables: Vec<(u32, u64)> = [(0, "nf_hooks_ingress"), (1, "nf_hooks_egress")]
        .into_iter()
        .filter_map(|(n, m)| b.offset_of("net_device", m).ok().map(|o| (n, o)))
        .collect();
    if tables.is_empty() {
        return None;
    }
    Some(NetdevLayout {
        dev_base_head: b.offset_of("net", "dev_base_head").ok()?,
        dev_list: b.offset_of("net_device", "dev_list").ok()?,
        name: b.offset_of("net_device", "name").ok()?,
        name_len: b.array_len("net_device", "name").ok()? as usize,
        tables,
    })
}

fn layout(k: &Kmem) -> Result<Layout, String> {
    let b = &k.btf;
    let e = |e: BtfError| e.to_string();
    let mut tables = Vec::new();
    for &(family, member) in TABLES {
        let path = format!("nf.{member}");
        // ARP and bridge tables exist only with their CONFIG_NETFILTER_FAMILY_*.
        if b.has_member("net", &path) {
            tables.push((
                family,
                b.offset_of("net", &path).map_err(e)?,
                b.array_len("net", &path).map_err(e)?,
            ));
        }
    }
    if tables.is_empty() {
        return Err("struct net has no netfilter hook tables (CONFIG_NETFILTER off)".into());
    }
    Ok(Layout {
        tables,
        num_entries: b
            .offset_of("nf_hook_entries", "num_hook_entries")
            .map_err(e)?,
        hooks: b.offset_of("nf_hook_entries", "hooks").map_err(e)?,
        entry_size: b.struct_size("nf_hook_entry").map_err(e)?,
        entry_hook: b.offset_of("nf_hook_entry", "hook").map_err(e)?,
        entry_priv: b.offset_of("nf_hook_entry", "priv").map_err(e)?,
        ops_hook: b.offset_of("nf_hook_ops", "hook").map_err(e)?,
        ops_priv: b.offset_of("nf_hook_ops", "priv").map_err(e)?,
        ops_pf: b.bitfield("nf_hook_ops", "pf").map_err(e)?,
        ops_type: b.bitfield("nf_hook_ops", "hook_ops_type").ok(),
        ops_hooknum: b.offset_of("nf_hook_ops", "hooknum").map_err(e)?,
        ops_priority: b.offset_of("nf_hook_ops", "priority").map_err(e)?,
        op_nf_tables: b.enum_value("NF_HOOK_OP_NF_TABLES"),
        op_bpf: b.enum_value("NF_HOOK_OP_BPF"),
        netdev: netdev_layout(k),
    })
}

fn read_field(k: &Kmem, addr: u64, (off, shift, bits): Field) -> std::io::Result<u32> {
    let word = k.kcore.u32(addr + off)?;
    Ok((word >> shift) & (u32::MAX >> (32 - bits)))
}

/// What registered a hook, as far as `ops->priv` says.
#[derive(Debug, Clone, PartialEq)]
pub enum Origin {
    Nft {
        family: u32,
        table: String,
        chain: String,
    },
    Bpf {
        prog_id: u32,
    },
    Native,
}

#[derive(Debug)]
pub struct NfHook {
    pub netns: u64,
    pub host: bool,
    pub family: &'static str,
    pub hooknum: u32,
    /// The device of a netdev hook.
    pub dev: Option<String>,
    pub index: u64,
    pub ops: u64,
    /// `ops->hook`: what the registration says runs.
    pub hook: CodeRef,
    /// `entries->hooks[i].hook`: what the packet path calls.
    pub entry_hook: CodeRef,
    pub priv_matches: bool,
    pub pf: u32,
    pub ops_hooknum: u32,
    pub priority: i32,
    pub origin: Origin,
}

/// Walk every namespace's hook tables. Returns the hooks read and the parts that
/// could not be.
pub fn walk(k: &'static Kmem) -> Result<(Vec<NfHook>, Vec<String>), String> {
    let l = layout(k)?;
    let (nets, mut gaps) = k.net_namespaces()?;
    let mut out = Vec::new();
    for ns in nets {
        let (net, netns) = (ns.addr, ns.inum);
        for &(family, off, count) in &l.tables {
            for hooknum in 0..count {
                let at = format!("netns {netns} {family}/{}", hooknum_name(family, hooknum));
                let table = match k.kcore.u64(net + off + hooknum as u64 * 8) {
                    Ok(0) => continue,
                    Ok(t) => t,
                    Err(e) => {
                        gaps.push(format!("{at}: {e}"));
                        continue;
                    }
                };
                let ctx = Ctx {
                    netns,
                    host: ns.host,
                    family,
                    hooknum,
                    dev: None,
                };
                if let Err(e) = read_table(k, &l, table, &ctx, &mut out, &mut gaps) {
                    gaps.push(format!("{at}: {e}"));
                }
            }
        }
        if let Some(nl) = &l.netdev
            && let Err(e) = walk_netdev(k, &l, nl, &ns, &mut out, &mut gaps)
        {
            gaps.push(format!("netns {netns} devices: {e}"));
        }
    }
    Ok((out, gaps))
}

struct Ctx {
    netns: u64,
    host: bool,
    family: &'static str,
    hooknum: u32,
    dev: Option<String>,
}

/// Ingress and egress tables of every device in one namespace.
fn walk_netdev(
    k: &'static Kmem,
    l: &Layout,
    nl: &NetdevLayout,
    ns: &super::NetNs,
    out: &mut Vec<NfHook>,
    gaps: &mut Vec<String>,
) -> Result<(), String> {
    for node in super::list_nodes(&k.kcore, ns.addr + nl.dev_base_head, MAX_DEVICES)? {
        let dev = node - nl.dev_list;
        let err = |e: std::io::Error| format!("net_device {dev:#x}: {e}");
        let name = k
            .kcore
            .cstr_array(dev + nl.name, nl.name_len)
            .map_err(err)?;
        for &(hooknum, off) in &nl.tables {
            let table = k.kcore.u64(dev + off).map_err(err)?;
            if table == 0 {
                continue;
            }
            let ctx = Ctx {
                netns: ns.inum,
                host: ns.host,
                family: "netdev",
                hooknum,
                dev: Some(name.clone()),
            };
            if let Err(e) = read_table(k, l, table, &ctx, out, gaps) {
                gaps.push(format!(
                    "netns {} netdev/{} dev {name}: {e}",
                    ns.inum,
                    hooknum_name("netdev", hooknum)
                ));
            }
        }
    }
    Ok(())
}

fn read_table(
    k: &'static Kmem,
    l: &Layout,
    table: u64,
    ctx: &Ctx,
    out: &mut Vec<NfHook>,
    gaps: &mut Vec<String>,
) -> Result<(), String> {
    let err = |e: std::io::Error| format!("nf_hook_entries {table:#x}: {e}");
    let n = k.kcore.u16(table + l.num_entries).map_err(err)? as u64;
    if n > MAX_ENTRIES {
        return Err(format!(
            "nf_hook_entries {table:#x}: implausible {n} entries"
        ));
    }
    let entries = table + l.hooks;
    // `struct nf_hook_ops *orig_ops[]` follows the entries (nf_hook_entries_get_hook_ops).
    let orig_ops = entries + n * l.entry_size;
    for i in 0..n {
        let entry = entries + i * l.entry_size;
        let entry_hook = k.kcore.u64(entry + l.entry_hook).map_err(err)?;
        let entry_priv = k.kcore.u64(entry + l.entry_priv).map_err(err)?;
        let ops = k.kcore.u64(orig_ops + i * 8).map_err(err)?;
        let oerr = |e: std::io::Error| format!("nf_hook_ops {ops:#x}: {e}");
        let hook = k.kcore.u64(ops + l.ops_hook).map_err(oerr)?;
        let ops_priv = k.kcore.u64(ops + l.ops_priv).map_err(oerr)?;
        let ops_type = match l.ops_type {
            Some(f) => Some(read_field(k, ops, f).map_err(oerr)? as i64),
            None => None,
        };
        let hook = k.resolve_code(hook);
        let origin = match origin(k, l, ops_type, &hook, ops_priv) {
            Ok(o) => o,
            // A chain or program that can't be named would be keyed apart from
            // nfnetlink's view of it; report the hole instead.
            Err(e) => {
                gaps.push(format!("nf_hook_ops {ops:#x}: {e}"));
                Origin::Native
            }
        };
        out.push(NfHook {
            netns: ctx.netns,
            host: ctx.host,
            family: ctx.family,
            hooknum: ctx.hooknum,
            dev: ctx.dev.clone(),
            index: i,
            ops,
            entry_hook: k.resolve_code(entry_hook),
            hook,
            priv_matches: entry_priv == ops_priv,
            pf: read_field(k, ops, l.ops_pf).map_err(oerr)?,
            ops_hooknum: k.kcore.u32(ops + l.ops_hooknum).map_err(oerr)?,
            priority: k.kcore.u32(ops + l.ops_priority).map_err(oerr)? as i32,
            origin,
        });
    }
    Ok(())
}

fn origin(
    k: &'static Kmem,
    l: &Layout,
    ops_type: Option<i64>,
    hook: &CodeRef,
    ops_priv: u64,
) -> Result<Origin, String> {
    // Kernels before hook_ops_type: nft base chains are the nft_do_chain_* hooks.
    let nft = match (ops_type, l.op_nf_tables) {
        (Some(t), Some(nft)) => t == nft,
        _ => hook
            .function()
            .is_some_and(|f| f.starts_with("nft_do_chain")),
    };
    if nft && ops_priv != 0 {
        return nft_chain(k, ops_priv);
    }
    if ops_type.is_some() && ops_type == l.op_bpf && ops_priv != 0 {
        let prog_id = k.bpf_prog_id(ops_priv)?;
        return Ok(Origin::Bpf { prog_id });
    }
    Ok(Origin::Native)
}

/// Table family, table name and chain name of an nft base chain.
fn nft_chain(k: &'static Kmem, chain: u64) -> Result<Origin, String> {
    let b = k.btf_for("nf_tables", "nft_chain")?;
    let e = |e: BtfError| e.to_string();
    let rd = |e: std::io::Error| format!("nft_chain {chain:#x}: {e}");
    let name = k
        .kcore
        .u64(chain + b.offset_of("nft_chain", "name").map_err(e)?)
        .map_err(rd)?;
    let table = k
        .kcore
        .u64(chain + b.offset_of("nft_chain", "table").map_err(e)?)
        .map_err(rd)?;
    let table_name = k
        .kcore
        .u64(table + b.offset_of("nft_table", "name").map_err(e)?)
        .map_err(rd)?;
    let family = read_field(k, table, b.bitfield("nft_table", "family").map_err(e)?).map_err(rd)?;
    Ok(Origin::Nft {
        family,
        // NFT_NAME_MAXLEN is 256.
        table: k.kcore.cstr_ptr(table_name, 256).map_err(rd)?,
        chain: k.kcore.cstr_ptr(name, 256).map_err(rd)?,
    })
}

/// The key `nfnetlink_hooks` gives the same entry: its `%ps` of `ops->hook`
/// prints `func [module]`, or the bare address when nothing names it.
fn key(h: &NfHook) -> KernelRef {
    match &h.origin {
        Origin::Bpf { prog_id } => KernelRef::Other(format!("nf_bpf:{prog_id}")),
        Origin::Nft {
            family,
            table,
            chain,
        } => KernelRef::NftChain {
            netns: (!h.host).then_some(h.netns),
            family: nft_family_name(*family),
            table: table.clone(),
            chain: chain.clone(),
        },
        Origin::Native => KernelRef::Function(match (h.hook.function(), &h.hook.module) {
            (Some(f), Some(m)) => format!("{f} [{m}]"),
            (Some(f), None) => f.to_string(),
            (None, _) => format!("{:#x}", h.hook.addr),
        }),
    }
}

fn observed(h: &NfHook, queried: Option<bool>) -> Observed {
    let hook_name = hooknum_name(h.family, h.hooknum);
    let (chain_family, chain_table, chain_name, bpf_prog_id) = match &h.origin {
        Origin::Nft {
            family,
            table,
            chain,
        } => (
            Some(nft_family_name(*family)),
            Some(table.clone()),
            Some(chain.clone()),
            None,
        ),
        Origin::Bpf { prog_id } => (None, None, None, Some(*prog_id)),
        Origin::Native => (None, None, None, None),
    };
    Observed {
        class: HookClass::Netfilter,
        kernel_ref: key(h),
        attach_point: Some({
            let mut at = format!("{}/{hook_name}", h.family);
            if let Some(d) = &h.dev {
                at = format!("{at} dev {d}");
            }
            if h.host {
                at
            } else {
                format!("netns:{} {at}", h.netns)
            }
        }),
        raw: json!({
            "netns":             h.netns,
            "host_netns":        h.host,
            "family":            h.family,
            "hooknum":           h.hooknum,
            "hook_name":         hook_name,
            "dev":               h.dev,
            "index":             h.index,
            "priority":          h.priority,
            "ops":               format!("{:#x}", h.ops),
            "ops_pf":            h.pf,
            "ops_hooknum":       h.ops_hooknum,
            "hook":              h.hook.display(),
            "hook_ref":          h.hook.to_json(),
            "entry_hook":        h.entry_hook.display(),
            "entry_hook_ref":    h.entry_hook.to_json(),
            "entry_matches_ops": h.entry_hook.addr == h.hook.addr && h.priv_matches,
            "chain_family":      chain_family,
            "chain_table":       chain_table,
            "chain_name":        chain_name,
            "bpf_prog_id":       bpf_prog_id,
            "nfnetlink_queried": queried,
        }),
    }
}

pub struct KmemNfHooks;

impl Collector for KmemNfHooks {
    fn name(&self) -> &'static str {
        "kmem_nf_hooks"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::Other
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        self.collect_with_gaps().map(|(o, _)| o)
    }
    fn collect_with_gaps(&self) -> Result<(Vec<Observed>, Vec<String>), CollectError> {
        let k = super::get()?;
        let (hooks, gaps) = walk(k).map_err(CollectError::Skipped)?;
        let queried = QUERIED_NETNS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let observed = hooks
            .iter()
            .map(|h| observed(h, queried.as_ref().map(|q| q.contains(&h.netns))))
            .collect();
        Ok((observed, gaps))
    }
}

#[cfg(test)]
mod tests {
    use super::super::Backing;
    use super::*;

    fn code(sym: Option<&str>, module: Option<&str>) -> CodeRef {
        CodeRef {
            addr: 0xffffffffc0001000,
            symbol: sym.map(String::from),
            module: module.map(String::from),
            backing: Backing::Kallsyms,
        }
    }

    fn hook(origin: Origin, host: bool, h: CodeRef) -> NfHook {
        NfHook {
            netns: 4026532000,
            host,
            family: "ipv4",
            hooknum: 1,
            dev: None,
            index: 0,
            ops: 0xffff888000002000,
            hook: h.clone(),
            entry_hook: h,
            priv_matches: true,
            pf: 2,
            ops_hooknum: 1,
            priority: 0,
            origin,
        }
    }

    /// Keys must equal nfnetlink_hooks' keys for the same entry.
    #[test]
    fn keys_match_nfnetlink() {
        let nft = Origin::Nft {
            family: 1,
            table: "hgn".into(),
            chain: "input".into(),
        };
        let h = hook(
            nft.clone(),
            true,
            code(Some("nft_do_chain_inet"), Some("nf_tables")),
        );
        assert_eq!(
            key(&h),
            KernelRef::NftChain {
                netns: None,
                family: "inet".into(),
                table: "hgn".into(),
                chain: "input".into()
            }
        );
        let h = hook(
            nft,
            false,
            code(Some("nft_do_chain_inet"), Some("nf_tables")),
        );
        assert!(matches!(
            key(&h),
            KernelRef::NftChain {
                netns: Some(4026532000),
                ..
            }
        ));

        let h = hook(
            Origin::Bpf { prog_id: 42 },
            true,
            code(Some("nf_hook_run_bpf"), None),
        );
        assert_eq!(key(&h), KernelRef::Other("nf_bpf:42".into()));

        let h = hook(
            Origin::Native,
            false,
            code(Some("ipv4_conntrack_in+0x0"), Some("nf_conntrack")),
        );
        assert_eq!(
            key(&h),
            KernelRef::Function("ipv4_conntrack_in [nf_conntrack]".into())
        );
        let h = hook(Origin::Native, true, code(None, None));
        assert_eq!(key(&h), KernelRef::Function("0xffffffffc0001000".into()));
    }

    #[test]
    fn raw_matches_nfnetlink_field_names() {
        let mut h = hook(
            Origin::Native,
            false,
            code(Some("selinux_ip_forward"), None),
        );
        h.entry_hook = code(Some("evil"), Some("rk"));
        let o = observed(&h, Some(true));
        assert_eq!(
            o.attach_point.as_deref(),
            Some("netns:4026532000 ipv4/local_in")
        );
        assert_eq!(o.raw["hook_name"], "local_in");
        assert_eq!(o.raw["host_netns"], false);
        assert_eq!(o.raw["entry_hook"], "evil [rk]");
        // Same address in this fake, so only the name differs; compare addresses.
        assert_eq!(o.raw["entry_matches_ops"], true);
        h.entry_hook.addr += 0x10;
        assert_eq!(observed(&h, None).raw["entry_matches_ops"], false);
        assert_eq!(
            observed(&h, None).raw["nfnetlink_queried"],
            serde_json::Value::Null
        );
    }

    #[test]
    fn collects_or_skips() {
        match KmemNfHooks.collect() {
            Ok(_) | Err(CollectError::Skipped(_)) => {}
            Err(CollectError::Failed(e)) => panic!("unexpected Failed: {e}"),
        }
    }
}
