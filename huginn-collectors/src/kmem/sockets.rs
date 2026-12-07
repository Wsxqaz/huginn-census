//! BPF socket filters held only by the socket they're attached to.
//!
//! A program attached with `SO_ATTACH_BPF` stays loaded through the socket:
//! the loader may close the program's fd, and then no `/proc/<pid>/fdinfo`
//! names it and the program looks orphaned. NetworkManager does this on its
//! DHCP and ARP sockets (n-dhcp4, n-acd). Its programs carry the host's MAC
//! address in their code, so their tags differ from host to host. This
//! walks each network namespace's packet sockets (`net->packet.sklist`),
//! reads the program behind each `sk->sk_filter`, and names the processes
//! holding the socket by its inode (`socket:[ino]` in `/proc/<pid>/fd`).
//! The result is group C, like a held fd: the processes that keep the
//! program loaded.
//!
//! Classic filters (`SO_ATTACH_FILTER`) are converted to programs with no
//! id; they are never in the prog IDR and are skipped. Only packet sockets
//! are walked: other families keep their sockets in per-protocol hash
//! tables.

use std::collections::HashMap;
use std::fs;

use huginn_core::{CollectError, Collector, HookClass, KernelRef, Observed, SourceGroup};
use serde_json::json;

use super::{Kmem, btf};

const MAX_SOCKETS: usize = 65536;

/// A packet socket with a BPF program attached.
#[derive(Debug, Clone, PartialEq)]
pub struct Filtered {
    pub netns: u64,
    pub inode: u64,
    pub prog_id: u32,
    pub prog_tag: String,
}

struct Offsets {
    sklist: u64,
    skc_node: u64,
    sk_filter: u64,
    sk_socket: u64,
    filter_prog: u64,
    prog_tag: u64,
    /// From `struct socket` to the inode allocated with it (`socket_alloc`)
    socket_inode: u64,
    i_ino: u64,
}

impl Offsets {
    fn read(b: &btf::Btf) -> Result<Offsets, String> {
        let e = |e: btf::BtfError| e.to_string();
        let sock = b.offset_of("socket_alloc", "socket").map_err(e)?;
        let inode = b.offset_of("socket_alloc", "vfs_inode").map_err(e)?;
        Ok(Offsets {
            sklist: b.offset_of("net", "packet.sklist").map_err(e)?,
            skc_node: b.offset_of("sock", "__sk_common.skc_node").map_err(e)?,
            sk_filter: b.offset_of("sock", "sk_filter").map_err(e)?,
            sk_socket: b.offset_of("sock", "sk_socket").map_err(e)?,
            filter_prog: b.offset_of("sk_filter", "prog").map_err(e)?,
            prog_tag: b.offset_of("bpf_prog", "tag").map_err(e)?,
            socket_inode: inode.wrapping_sub(sock),
            i_ino: b.offset_of("inode", "i_ino").map_err(e)?,
        })
    }
}

pub fn tag_hex(tag: &[u8]) -> String {
    tag.iter().map(|b| format!("{b:02x}")).collect()
}

/// Every packet socket with a BPF program (one with an id) attached, and
/// what could not be read.
pub fn walk(k: &Kmem) -> Result<(Vec<Filtered>, Vec<String>), String> {
    let o = Offsets::read(&k.btf)?;
    let (namespaces, mut gaps) = k.net_namespaces()?;
    let mut out = Vec::new();
    for ns in namespaces {
        let mut node = match k.kcore.u64(ns.addr + o.sklist) {
            Ok(n) => n,
            Err(e) => {
                gaps.push(format!("packet sockets of netns {}: {e}", ns.inum));
                continue;
            }
        };
        let mut n = 0;
        while node != 0 {
            n += 1;
            if n > MAX_SOCKETS {
                gaps.push(format!(
                    "netns {} has over {MAX_SOCKETS} packet sockets, stopped",
                    ns.inum
                ));
                break;
            }
            let sk = node - o.skc_node;
            match socket_filter(k, &o, sk) {
                Ok(Some((prog_id, prog_tag, inode))) => out.push(Filtered {
                    netns: ns.inum,
                    inode,
                    prog_id,
                    prog_tag,
                }),
                Ok(None) => {}
                Err(e) => gaps.push(format!("packet socket {sk:#x}: {e}")),
            }
            node = match k.kcore.u64(node) {
                Ok(next) => next,
                Err(e) => {
                    gaps.push(format!("packet socket list of netns {}: {e}", ns.inum));
                    break;
                }
            };
        }
    }
    Ok((out, gaps))
}

/// The program on one socket: (id, tag, socket inode), or None without one.
fn socket_filter(k: &Kmem, o: &Offsets, sk: u64) -> Result<Option<(u32, String, u64)>, String> {
    let rd = |a: u64| k.kcore.u64(a).map_err(|e| e.to_string());
    let filter = rd(sk + o.sk_filter)?;
    if filter == 0 {
        return Ok(None);
    }
    let prog = rd(filter + o.filter_prog)?;
    if prog == 0 {
        return Ok(None);
    }
    let id = k.bpf_prog_id(prog)?;
    if id == 0 {
        return Ok(None);
    }
    let mut tag = [0u8; 8];
    k.kcore
        .read(prog + o.prog_tag, &mut tag)
        .map_err(|e| e.to_string())?;
    let socket = rd(sk + o.sk_socket)?;
    let inode = if socket == 0 {
        0
    } else {
        rd(socket.wrapping_add(o.socket_inode) + o.i_ino)?
    };
    Ok(Some((id, tag_hex(&tag), inode)))
}

/// Socket inode → the pids holding it, from `/proc/<pid>/fd`.
fn socket_holders() -> HashMap<u64, Vec<u32>> {
    let mut out: HashMap<u64, Vec<u32>> = HashMap::new();
    let Ok(procs) = fs::read_dir("/proc") else {
        return out;
    };
    for p in procs.flatten() {
        let Ok(pid) = p.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(fds) = fs::read_dir(p.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Some(ino) = fs::read_link(fd.path())
                .ok()
                .and_then(|t| socket_inode(&t.to_string_lossy()))
            {
                let pids = out.entry(ino).or_default();
                if !pids.contains(&pid) {
                    pids.push(pid);
                }
            }
        }
    }
    out
}

/// `socket:[12345]` → 12345.
pub fn socket_inode(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// One observation per process holding a filtered socket; a socket no
/// process holds yields none (the program stays an orphan).
pub fn observations(sockets: &[Filtered], holders: &HashMap<u64, Vec<u32>>) -> Vec<Observed> {
    let mut out = Vec::new();
    for s in sockets {
        for &pid in holders.get(&s.inode).into_iter().flatten() {
            out.push(Observed {
                class: HookClass::BpfProg,
                kernel_ref: KernelRef::BpfProgTag(s.prog_tag.clone()),
                attach_point: None,
                raw: json!({
                    "pid":      pid,
                    "prog_id":  s.prog_id,
                    "prog_tag": s.prog_tag,
                    "socket":   "packet",
                    "inode":    s.inode,
                    "netns":    s.netns,
                }),
            });
        }
    }
    out
}

pub struct KmemSocketFilters;

impl Collector for KmemSocketFilters {
    fn name(&self) -> &'static str {
        "kmem_socket_filters"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::C
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        self.collect_with_gaps().map(|(o, _)| o)
    }
    fn collect_with_gaps(&self) -> Result<(Vec<Observed>, Vec<String>), CollectError> {
        let k = super::get()?;
        let (sockets, gaps) = walk(k).map_err(CollectError::Skipped)?;
        Ok((observations(&sockets, &socket_holders()), gaps))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_links() {
        assert_eq!(socket_inode("socket:[48213]"), Some(48213));
        assert_eq!(socket_inode("anon_inode:bpf-prog"), None);
        assert_eq!(socket_inode("socket:[x]"), None);
        assert_eq!(socket_inode("/dev/null"), None);
    }

    #[test]
    fn tags_print_like_the_idr() {
        assert_eq!(
            tag_hex(&[0x18, 0xa3, 0x3f, 0x7b, 0x0b, 0x9b, 0x69, 0x70]),
            "18a33f7b0b9b6970"
        );
    }

    fn filtered(inode: u64) -> Filtered {
        Filtered {
            netns: 4026531840,
            inode,
            prog_id: 184,
            prog_tag: "18a33f7b0b9b6970".into(),
        }
    }

    #[test]
    fn a_held_socket_names_its_holders() {
        let holders = HashMap::from([(48213, vec![698]), (1, vec![1])]);
        let o = observations(&[filtered(48213)], &holders);
        assert_eq!(o.len(), 1);
        assert_eq!(o[0].class, HookClass::BpfProg);
        assert_eq!(
            o[0].kernel_ref,
            KernelRef::BpfProgTag("18a33f7b0b9b6970".into())
        );
        assert_eq!(o[0].raw["pid"], 698);
        assert_eq!(o[0].raw["prog_id"], 184);
        assert_eq!(o[0].raw["socket"], "packet");
    }

    #[test]
    fn an_unheld_socket_names_no_one() {
        let holders = HashMap::from([(1, vec![1])]);
        assert!(observations(&[filtered(48213)], &holders).is_empty());
    }

    #[test]
    fn collects_or_skips() {
        match KmemSocketFilters.collect() {
            Ok(_) | Err(CollectError::Skipped(_)) => {}
            Err(CollectError::Failed(e)) => panic!("unexpected Failed: {e}"),
        }
    }
}
