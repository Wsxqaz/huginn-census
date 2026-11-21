//! Notifier chain callbacks, from well-known chain heads in kernel memory.
//!
//! A notifier chain is a priority-sorted list of `struct notifier_block`, each
//! with a callback the kernel runs on an event. Several are favourites of
//! rootkits and keyloggers: `keyboard_notifier_list` sees every keystroke,
//! `module_notify_list` every module load (to tamper with or hide the next
//! one), `netdev_chain` every interface change. Nothing in user space lists
//! them.
//!
//! The chain heads are static globals of known kinds, found in kallsyms; each
//! network namespace also has its own `netdev_chain`. Callbacks are grouped
//! per (chain, namespace, owning module), so a module's callbacks on a chain
//! are one hook, keyed `notifier:<chain> <owner>` (`vmlinux` for the core
//! kernel, `unbacked` for code in no module).

use std::collections::BTreeMap;

use huginn_core::{CollectError, Collector, HookClass, KernelRef, Observed, SourceGroup};
use serde_json::json;

use super::btf::BtfError;
use super::{Backing, CodeRef, Kmem};

const MAX_BLOCKS: usize = 4096;

#[derive(Debug, Clone, Copy)]
enum HeadKind {
    Atomic,
    Blocking,
    Raw,
}

impl HeadKind {
    fn struct_name(self) -> &'static str {
        match self {
            HeadKind::Atomic => "atomic_notifier_head",
            HeadKind::Blocking => "blocking_notifier_head",
            HeadKind::Raw => "raw_notifier_head",
        }
    }
}

/// Chains read when the kernel has them, with the kind each is declared as.
const CHAINS: &[(&str, HeadKind)] = &[
    ("keyboard_notifier_list", HeadKind::Atomic),
    ("vt_notifier_list", HeadKind::Atomic),
    ("module_notify_list", HeadKind::Blocking),
    ("netdev_chain", HeadKind::Raw),
    ("inetaddr_chain", HeadKind::Blocking),
    ("inetaddr_validator_chain", HeadKind::Blocking),
    ("inet6addr_chain", HeadKind::Atomic),
    ("inet6addr_validator_chain", HeadKind::Blocking),
    ("netlink_chain", HeadKind::Blocking),
    ("usb_notifier_list", HeadKind::Blocking),
    ("die_chain", HeadKind::Atomic),
    ("panic_notifier_list", HeadKind::Atomic),
    ("reboot_notifier_list", HeadKind::Blocking),
    ("restart_handler_list", HeadKind::Atomic),
    ("power_off_handler_list", HeadKind::Atomic),
    ("pm_chain_head", HeadKind::Blocking),
    ("oom_notify_list", HeadKind::Blocking),
    ("vmap_notify_list", HeadKind::Blocking),
    ("crypto_chain", HeadKind::Blocking),
];

#[derive(Debug)]
pub struct Block {
    pub chain: &'static str,
    /// Namespace inode of a per-namespace chain; `None` for global chains.
    pub netns: Option<u64>,
    pub host_netns: bool,
    pub addr: u64,
    pub callback: CodeRef,
    pub priority: i32,
}

impl Block {
    /// The module the callback lives in, `vmlinux`, or `unbacked`.
    pub fn owner(&self) -> &str {
        match (&self.callback.module, self.callback.backing) {
            (Some(m), _) => m,
            (None, Backing::None) => "unbacked",
            (None, _) => "vmlinux",
        }
    }
}

struct Layout {
    call: u64,
    next: u64,
    priority: u64,
}

pub fn walk(k: &Kmem) -> Result<(Vec<Block>, Vec<String>), String> {
    let b = &k.btf;
    let e = |e: BtfError| e.to_string();
    let l = Layout {
        call: b.offset_of("notifier_block", "notifier_call").map_err(e)?,
        next: b.offset_of("notifier_block", "next").map_err(e)?,
        priority: b.offset_of("notifier_block", "priority").map_err(e)?,
    };
    let mut out = Vec::new();
    let mut gaps = Vec::new();
    for &(chain, kind) in CHAINS {
        // Chains vary with kernel version and config; a missing one isn't a gap.
        let addr = match k.syms().core_addrs(chain).as_slice() {
            [] => continue,
            [a] => *a,
            _ => {
                gaps.push(format!("kallsyms has several symbols named {chain}"));
                continue;
            }
        };
        let head = b.offset_of(kind.struct_name(), "head").map_err(e)?;
        read_chain(k, &l, chain, addr + head, None, &mut out, &mut gaps);
    }

    if let Ok(off) = b.offset_of("net", "netdev_chain.head") {
        let (nets, ns_gaps) = k.net_namespaces()?;
        gaps.extend(ns_gaps);
        for ns in nets {
            let before = out.len();
            read_chain(
                k,
                &l,
                "netdev_chain",
                ns.addr + off,
                Some(ns.inum),
                &mut out,
                &mut gaps,
            );
            for blk in &mut out[before..] {
                blk.host_netns = ns.host;
            }
        }
    }
    Ok((out, gaps))
}

fn read_chain(
    k: &Kmem,
    l: &Layout,
    chain: &'static str,
    head: u64,
    netns: Option<u64>,
    out: &mut Vec<Block>,
    gaps: &mut Vec<String>,
) {
    let at = match netns {
        Some(n) => format!("{chain} (netns {n})"),
        None => chain.to_string(),
    };
    let mut nb = match k.kcore.u64(head) {
        Ok(n) => n,
        Err(e) => {
            gaps.push(format!("{at}: {e}"));
            return;
        }
    };
    let mut n = 0;
    while nb != 0 {
        if n >= MAX_BLOCKS {
            gaps.push(format!("{at}: more than {MAX_BLOCKS} blocks, stopped"));
            return;
        }
        let read = || -> std::io::Result<(u64, i32, u64)> {
            Ok((
                k.kcore.u64(nb + l.call)?,
                k.kcore.u32(nb + l.priority)? as i32,
                k.kcore.u64(nb + l.next)?,
            ))
        };
        match read() {
            Ok((call, priority, next)) => {
                out.push(Block {
                    chain,
                    netns,
                    host_netns: false,
                    addr: nb,
                    callback: k.resolve_code(call),
                    priority,
                });
                nb = next;
            }
            Err(e) => {
                gaps.push(format!(
                    "{at}: notifier_block {nb:#x}: {e}; chain cut short"
                ));
                return;
            }
        }
        n += 1;
    }
}

fn key(chain: &str, netns: Option<u64>, host: bool, owner: &str) -> KernelRef {
    match netns {
        Some(n) if !host => KernelRef::Other(format!("notifier:{chain}[netns {n}] {owner}")),
        _ => KernelRef::Other(format!("notifier:{chain} {owner}")),
    }
}

fn observations(blocks: &[Block]) -> Vec<Observed> {
    let mut groups: BTreeMap<(&str, Option<u64>, &str), Vec<&Block>> = BTreeMap::new();
    for b in blocks {
        groups
            .entry((b.chain, b.netns, b.owner()))
            .or_default()
            .push(b);
    }
    groups
        .into_iter()
        .map(|((chain, netns, owner), blocks)| {
            let host = blocks[0].host_netns;
            Observed {
                class: HookClass::Notifier,
                kernel_ref: key(chain, netns, host, owner),
                attach_point: Some(chain.to_string()),
                raw: json!({
                    "chain":      chain,
                    "netns":      netns,
                    "host_netns": netns.map(|_| host),
                    "owner":      owner,
                    "callbacks":  blocks.iter().map(|b| json!({
                        "func":           b.callback.display(),
                        "func_ref":       b.callback.to_json(),
                        "priority":       b.priority,
                        "notifier_block": format!("{:#x}", b.addr),
                    })).collect::<Vec<_>>(),
                }),
            }
        })
        .collect()
}

pub struct KmemNotifiers;

impl Collector for KmemNotifiers {
    fn name(&self) -> &'static str {
        "kmem_notifiers"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::Other
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        self.collect_with_gaps().map(|(o, _)| o)
    }
    fn collect_with_gaps(&self) -> Result<(Vec<Observed>, Vec<String>), CollectError> {
        let k = super::get()?;
        let (blocks, gaps) = walk(k).map_err(CollectError::Skipped)?;
        Ok((observations(&blocks), gaps))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(chain: &'static str, module: Option<&str>, backing: Backing) -> Block {
        Block {
            chain,
            netns: None,
            host_netns: false,
            addr: 0xffff888000001000,
            callback: CodeRef {
                addr: 0xffffffffc0001000,
                symbol: Some("cb".into()),
                module: module.map(String::from),
                backing,
            },
            priority: 0,
        }
    }

    #[test]
    fn one_hook_per_chain_and_owner() {
        let blocks = [
            block(
                "keyboard_notifier_list",
                Some("hgn_hook"),
                Backing::Kallsyms,
            ),
            block("netdev_chain", None, Backing::Kallsyms),
            block("netdev_chain", None, Backing::Kallsyms),
            block("netdev_chain", None, Backing::None),
        ];
        let obs = observations(&blocks);
        let keys: Vec<_> = obs.iter().map(|o| o.kernel_ref.clone()).collect();
        assert_eq!(
            keys,
            vec![
                KernelRef::Other("notifier:keyboard_notifier_list hgn_hook".into()),
                KernelRef::Other("notifier:netdev_chain unbacked".into()),
                KernelRef::Other("notifier:netdev_chain vmlinux".into()),
            ]
        );
        assert_eq!(obs[2].raw["callbacks"].as_array().unwrap().len(), 2);
        assert_eq!(obs[0].raw["callbacks"][0]["func"], "cb [hgn_hook]");
    }

    #[test]
    fn container_chains_are_keyed_by_namespace() {
        let mut b = block("netdev_chain", Some("veth"), Backing::Kallsyms);
        b.netns = Some(4026532000);
        assert_eq!(
            observations(std::slice::from_ref(&b))[0].kernel_ref,
            KernelRef::Other("notifier:netdev_chain[netns 4026532000] veth".into())
        );
        b.host_netns = true;
        assert_eq!(
            observations(&[b])[0].kernel_ref,
            KernelRef::Other("notifier:netdev_chain veth".into())
        );
    }

    #[test]
    fn collects_or_skips() {
        match KmemNotifiers.collect() {
            Ok(_) | Err(CollectError::Skipped(_)) => {}
            Err(CollectError::Failed(e)) => panic!("unexpected Failed: {e}"),
        }
    }
}
