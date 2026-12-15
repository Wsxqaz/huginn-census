//! BPF link enumeration via LINK_GET_NEXT_ID / LINK_GET_FD_BY_ID / OBJ_GET_INFO_BY_FD
//! (source group A: link_idr).
//!
//! Requires root (CAP_BPF or CAP_SYS_ADMIN).  Returns `Skipped` without it.
//!
//! For each link we record the common fields (id, type, prog_id) and, where the
//! union layout makes it unambiguous without a pointer round-trip, the attach_type.
//! Arms that carry user-space buffer pointers (kprobe_multi, raw_tracepoint,
//! iter) are left with attach_type = null. A uprobe link (a perf event on a
//! uprobe, 6.6+; uprobe_multi, 6.8+) also gives an observation of each
//! uprobe it attaches to, keyed like `kmem_uprobes` does.

use std::mem;
use std::os::unix::io::RawFd;

use huginn_core::{CollectError, Collector, HookClass, KernelRef, Observed, SourceGroup};
use serde_json::json;

use super::names;

pub struct BpfLinkIdr;

// ── syscall constants ─────────────────────────────────────────────────────────

const BPF_LINK_GET_NEXT_ID: u32 = 31;
const BPF_LINK_GET_FD_BY_ID: u32 = 30;
const BPF_OBJ_GET_INFO_BY_FD: u32 = 15;

// ── link type constants (bpf_link_type, v7.1) ────────────────────────────────
// Values 0-based.  Underscore-prefix silences dead_code on the arms we decode
// only via their numeric value in the match; named constants keep the source
// readable and verifiable against the kernel header.
const _BPF_LINK_TYPE_RAW_TRACEPOINT: u32 = 1; // pointer arm – not decoded
const BPF_LINK_TYPE_TRACING: u32 = 2;
const BPF_LINK_TYPE_CGROUP: u32 = 3;
const _BPF_LINK_TYPE_ITER: u32 = 4; // pointer arm – not decoded
const BPF_LINK_TYPE_NETNS: u32 = 5;
const BPF_LINK_TYPE_XDP: u32 = 6;
const BPF_LINK_TYPE_PERF_EVENT: u32 = 7; // pointer arm – uprobes only (6.6+)
const _BPF_LINK_TYPE_KPROBE_MULTI: u32 = 8; // pointer arm – not decoded
const BPF_LINK_TYPE_STRUCT_OPS: u32 = 9;
const BPF_LINK_TYPE_NETFILTER: u32 = 10;
const BPF_LINK_TYPE_TCX: u32 = 11;
const BPF_LINK_TYPE_UPROBE_MULTI: u32 = 12; // pointer arm – decoded (6.8+)
const BPF_LINK_TYPE_NETKIT: u32 = 13;
const BPF_LINK_TYPE_SOCKMAP: u32 = 14;

// ── bpf_link_info layout ─────────────────────────────────────────────────────
//
// From include/uapi/linux/bpf.h (v7.1):
//   struct bpf_link_info {
//       __u32 type;          // offset  0
//       __u32 id;            // offset  4
//       __u32 prog_id;       // offset  8
//       /* 4 bytes pad */
//       union { ... };       // offset 16, size 48
//   } __attribute__((aligned(8)));  // total 64 bytes
//
// Union arm sizes (all measured in bytes from union start = offset 16):
//   tracing:    attach_type u32 at [0]
//   cgroup:     cgroup_id u64 at [0], attach_type u32 at [8]
//   netns:      netns_ino u32 at [0], attach_type u32 at [4]
//   xdp:        ifindex u32 at [0]
//   netfilter:  pf u32 at [0], hooknum u32 at [4], priority i32 at [8], flags u32 at [12]
//   tcx:        ifindex u32 at [0], attach_type u32 at [4]
//   netkit:     ifindex u32 at [0], attach_type u32 at [4]
//   sockmap:    map_id u32 at [0], attach_type u32 at [4]
//   struct_ops: map_id u32 at [0]
//
// Arms with user-space buffer pointers that need a second round-trip:
//   raw_tracepoint, iter, kprobe_multi, uprobe_multi, perf_event
//   → we record link_type only; attach_type/attach_point left null.

#[repr(C, align(8))]
struct BpfLinkInfo {
    link_type: u32,        // offset 0
    id: u32,               // offset 4
    prog_id: u32,          // offset 8
    _pad: u32,             // offset 12
    union_bytes: [u8; 48], // offset 16
}

// ── attr overlays (same pattern as prog_idr) ─────────────────────────────────

#[repr(C)]
struct BpfAttrNextId {
    start_id: u32,
    next_id: u32,
    _pad: [u8; 120],
}

#[repr(C)]
struct BpfAttrGetFd {
    id: u32,
    _pad: [u8; 124],
}

#[repr(C)]
struct BpfAttrObjInfo {
    bpf_fd: u32,
    info_len: u32,
    info: u64, // pointer to BpfLinkInfo
    _pad: [u8; 112],
}

fn bpf_syscall(cmd: u32, attr: *mut u8, size: u32) -> libc::c_long {
    unsafe { libc::syscall(libc::SYS_bpf, cmd, attr, size) }
}

fn link_get_next_id(start_id: u32) -> Result<u32, i32> {
    let mut attr = BpfAttrNextId {
        start_id,
        next_id: 0,
        _pad: [0; 120],
    };
    let r = bpf_syscall(
        BPF_LINK_GET_NEXT_ID,
        &mut attr as *mut _ as *mut u8,
        mem::size_of::<BpfAttrNextId>() as u32,
    );
    if r < 0 {
        Err(unsafe { *libc::__errno_location() })
    } else {
        Ok(attr.next_id)
    }
}

fn link_get_fd_by_id(id: u32) -> Result<RawFd, i32> {
    let mut attr = BpfAttrGetFd { id, _pad: [0; 124] };
    let r = bpf_syscall(
        BPF_LINK_GET_FD_BY_ID,
        &mut attr as *mut _ as *mut u8,
        mem::size_of::<BpfAttrGetFd>() as u32,
    );
    if r < 0 {
        Err(unsafe { *libc::__errno_location() })
    } else {
        Ok(r as RawFd)
    }
}

fn link_get_info(fd: RawFd) -> Result<BpfLinkInfo, i32> {
    // SAFETY: BpfLinkInfo is repr(C,align(8)) with no uninitialized reads.
    let mut info: BpfLinkInfo = unsafe { mem::zeroed() };
    let mut attr = BpfAttrObjInfo {
        bpf_fd: fd as u32,
        info_len: mem::size_of::<BpfLinkInfo>() as u32,
        info: &mut info as *mut _ as u64,
        _pad: [0; 112],
    };
    let r = bpf_syscall(
        BPF_OBJ_GET_INFO_BY_FD,
        &mut attr as *mut _ as *mut u8,
        mem::size_of::<BpfAttrObjInfo>() as u32,
    );
    if r < 0 {
        Err(unsafe { *libc::__errno_location() })
    } else {
        Ok(info)
    }
}

// ── union accessors ───────────────────────────────────────────────────────────

fn u32_at(bytes: &[u8; 48], offset: usize) -> u32 {
    u32::from_ne_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8; 48], offset: usize) -> u64 {
    u64::from_ne_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

/// Returns (attach_type, attach_type_name, extra JSON fields) for arms where
/// we can safely read the type without a pointer round-trip.
fn decode_union(link_type: u32, b: &[u8; 48]) -> (Option<u32>, Option<String>, serde_json::Value) {
    match link_type {
        BPF_LINK_TYPE_TRACING => {
            let at = u32_at(b, 0);
            let name = names::attach_type(at).map(str::to_string);
            (
                Some(at),
                name,
                json!({ "target_obj_id": u32_at(b, 4), "target_btf_id": u32_at(b, 8) }),
            )
        }
        BPF_LINK_TYPE_CGROUP => {
            let cgroup_id = u64_at(b, 0);
            let at = u32_at(b, 8);
            let name = names::attach_type(at).map(str::to_string);
            (Some(at), name, json!({ "cgroup_id": cgroup_id }))
        }
        BPF_LINK_TYPE_NETNS => {
            let netns_ino = u32_at(b, 0);
            let at = u32_at(b, 4);
            let name = names::attach_type(at).map(str::to_string);
            (Some(at), name, json!({ "netns_ino": netns_ino }))
        }
        BPF_LINK_TYPE_XDP => (None, None, json!({ "ifindex": u32_at(b, 0) })),
        BPF_LINK_TYPE_NETFILTER => (
            None,
            None,
            json!({
                "pf":       u32_at(b, 0),
                "hooknum":  u32_at(b, 4),
                "priority": u32_at(b, 8) as i32,
                "flags":    u32_at(b, 12),
            }),
        ),
        BPF_LINK_TYPE_TCX | BPF_LINK_TYPE_NETKIT => {
            let at = u32_at(b, 4);
            let name = names::attach_type(at).map(str::to_string);
            (Some(at), name, json!({ "ifindex": u32_at(b, 0) }))
        }
        BPF_LINK_TYPE_SOCKMAP => {
            let at = u32_at(b, 4);
            let name = names::attach_type(at).map(str::to_string);
            (Some(at), name, json!({ "map_id": u32_at(b, 0) }))
        }
        BPF_LINK_TYPE_STRUCT_OPS => (None, None, json!({ "map_id": u32_at(b, 0) })),
        // Pointer-carrying arms: raw_tracepoint, iter, kprobe_multi,
        // uprobe_multi, perf_event — record nothing beyond the type.
        _ => (None, None, json!({})),
    }
}

// ── uprobe arms ──────────────────────────────────────────────────────────────

/// The uprobes a link attaches its program to: the file as the kernel names
/// it and each offset in it.
#[derive(Debug, Clone, PartialEq)]
struct UprobeTargets {
    path: String,
    offsets: Vec<u64>,
    ret: bool,
}

/// OBJ_GET_INFO_BY_FD into a caller-filled `bpf_link_info` (64 bytes),
/// for the arms that take user buffers.
fn link_info_into(fd: RawFd, info: &mut [u64; 8]) -> Result<(), i32> {
    let mut attr = BpfAttrObjInfo {
        bpf_fd: fd as u32,
        info_len: 64,
        info: info.as_mut_ptr() as u64,
        _pad: [0; 112],
    };
    let r = bpf_syscall(
        BPF_OBJ_GET_INFO_BY_FD,
        &mut attr as *mut _ as *mut u8,
        mem::size_of::<BpfAttrObjInfo>() as u32,
    );
    if r < 0 { Err(unsafe { *libc::__errno_location() }) } else { Ok(()) }
}

fn word_u32(info: &[u64; 8], byte: usize) -> u32 {
    let w = info[byte / 8].to_ne_bytes();
    let o = byte % 8;
    u32::from_ne_bytes(w[o..o + 4].try_into().unwrap())
}

fn set_u32(info: &mut [u64; 8], byte: usize, v: u32) {
    let mut w = info[byte / 8].to_ne_bytes();
    let o = byte % 8;
    w[o..o + 4].copy_from_slice(&v.to_ne_bytes());
    info[byte / 8] = u64::from_ne_bytes(w);
}

fn cstring(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

/// A perf event link's uprobe (6.6+): `perf_event.type` at 16, then the
/// uprobe arm: `file_name` at 24, `name_len` at 32, `offset` at 36. The
/// name is the path the probe was made with.
fn perf_event_uprobe(fd: RawFd) -> Option<UprobeTargets> {
    let mut name = vec![0u8; 4096];
    let mut info = [0u64; 8];
    info[3] = name.as_mut_ptr() as u64;
    set_u32(&mut info, 32, name.len() as u32);
    link_info_into(fd, &mut info).ok()?;
    let ret = match names::perf_event_type(word_u32(&info, 16)) {
        Some("uprobe") => false,
        Some("uretprobe") => true,
        _ => return None,
    };
    Some(UprobeTargets {
        path: cstring(&name),
        offsets: vec![word_u32(&info, 36) as u64],
        ret,
    })
}

/// A uprobe_multi link (6.8+): `path` at 16, `offsets` at 24, `path_size`
/// at 48, `count` at 52, `flags` at 56 (`BPF_F_UPROBE_MULTI_RETURN`). Asked
/// twice: once for the count, once for that many offsets. The path is the
/// kernel's `d_path`, ` (deleted)` and all.
fn uprobe_multi(fd: RawFd) -> Option<UprobeTargets> {
    let mut path = vec![0u8; 4096];
    let mut info = [0u64; 8];
    info[2] = path.as_mut_ptr() as u64;
    set_u32(&mut info, 48, path.len() as u32);
    link_info_into(fd, &mut info).ok()?;
    let count = word_u32(&info, 52) as usize;
    let mut offsets = vec![0u64; count.min(1 << 16)];
    if !offsets.is_empty() {
        let mut info = [0u64; 8];
        info[2] = path.as_mut_ptr() as u64;
        set_u32(&mut info, 48, path.len() as u32);
        info[3] = offsets.as_mut_ptr() as u64;
        set_u32(&mut info, 52, offsets.len() as u32);
        link_info_into(fd, &mut info).ok()?;
    }
    Some(UprobeTargets {
        path: cstring(&path),
        offsets,
        ret: word_u32(&info, 56) & 1 != 0,
    })
}

fn uprobe_targets(fd: RawFd, link_type: u32) -> Option<UprobeTargets> {
    match link_type {
        BPF_LINK_TYPE_PERF_EVENT => perf_event_uprobe(fd),
        BPF_LINK_TYPE_UPROBE_MULTI => uprobe_multi(fd),
        _ => None,
    }
}

/// One observation per uprobe the link attaches to, keyed like the
/// kernel's table of uprobes.
fn uprobe_observations(
    link_id: u32,
    prog_id: u32,
    link_type_name: &str,
    t: &UprobeTargets,
    syms: &mut crate::uprobe::Symbolizer,
) -> Vec<Observed> {
    t.offsets
        .iter()
        .map(|&off| {
            let (kernel_ref, deleted) = crate::uprobe::key_for_path(&t.path, off);
            let mut raw = json!({
                "link_id":        link_id,
                "prog_id":        prog_id,
                "link_type_name": link_type_name,
                "path":           t.path,
                "offset":         off,
                "ret":            t.ret,
                "deleted":        deleted,
            });
            crate::uprobe::merge(&mut raw, syms.describe(&t.path, off));
            Observed {
                class: HookClass::Uprobe,
                kernel_ref,
                attach_point: Some(t.path.clone()),
                raw,
            }
        })
        .collect()
}

// ── Collector impl ────────────────────────────────────────────────────────────

impl Collector for BpfLinkIdr {
    fn name(&self) -> &'static str {
        "bpf_link_idr"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::A
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        let mut out = Vec::new();
        let mut id = 0u32;
        let mut syms = crate::uprobe::Symbolizer::default();

        loop {
            id = match link_get_next_id(id) {
                Ok(next) => next,
                Err(libc::ENOENT) => break,
                Err(libc::EPERM) | Err(libc::EACCES) => {
                    return Err(CollectError::Skipped(
                        "bpf_link_idr: EPERM (need CAP_BPF or CAP_SYS_ADMIN)".into(),
                    ));
                }
                Err(e) => {
                    return Err(CollectError::Skipped(format!(
                        "bpf_link_idr: LINK_GET_NEXT_ID errno {e}"
                    )));
                }
            };

            let fd = match link_get_fd_by_id(id) {
                Ok(f) => f,
                Err(libc::ENOENT) => continue, // gone between iterations
                Err(e) => {
                    return Err(CollectError::Skipped(format!(
                        "bpf_link_idr: LINK_GET_FD_BY_ID({id}) errno {e}"
                    )));
                }
            };

            let info = match link_get_info(fd) {
                Ok(i) => i,
                Err(e) => {
                    unsafe { libc::close(fd) };
                    return Err(CollectError::Skipped(format!(
                        "bpf_link_idr: OBJ_GET_INFO({id}) errno {e}"
                    )));
                }
            };
            let uprobes = uprobe_targets(fd, info.link_type);
            unsafe { libc::close(fd) };

            let link_type_name = names::link_type(info.link_type)
                .unwrap_or("unknown")
                .to_string();
            let (attach_type, attach_type_name, extra) =
                decode_union(info.link_type, &info.union_bytes);

            // The kernel_ref is the link's own ID; prog_id cross-references prog_idr.
            out.push(Observed {
                class: HookClass::BpfLink,
                kernel_ref: KernelRef::BpfLinkId(id),
                attach_point: attach_type_name.clone(),
                raw: {
                    let mut v = json!({
                        "id":               id,
                        "link_type":        info.link_type,
                        "link_type_name":   link_type_name,
                        "prog_id":          info.prog_id,
                        "attach_type":      attach_type,
                        "attach_type_name": attach_type_name,
                    });
                    // Merge type-specific extra fields into the top-level object.
                    if let Some(base) = v.as_object_mut() {
                        if let Some(ext) = extra.as_object() {
                            for (k, val) in ext {
                                base.insert(k.clone(), val.clone());
                            }
                        }
                    }
                    if let Some(t) = &uprobes {
                        v["uprobe_path"] = json!(t.path);
                        v["uprobe_offsets"] = json!(t.offsets);
                    }
                    v
                },
            });
            if let Some(t) = &uprobes {
                out.extend(uprobe_observations(id, info.prog_id, &link_type_name, t, &mut syms));
            }
        }

        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn u32_at_reads_little_endian() {
        let mut b = [0u8; 48];
        b[4] = 0x0A;
        b[5] = 0x00;
        b[6] = 0x00;
        b[7] = 0x00;
        assert_eq!(u32_at(&b, 4), 0x0A);
    }

    #[test]
    fn decode_tracing_arm() {
        let mut b = [0u8; 48];
        // attach_type = 27 (lsm_mac), target_obj_id = 1, target_btf_id = 2
        b[0..4].copy_from_slice(&27u32.to_ne_bytes());
        b[4..8].copy_from_slice(&1u32.to_ne_bytes());
        b[8..12].copy_from_slice(&2u32.to_ne_bytes());
        let (at, name, extra) = decode_union(BPF_LINK_TYPE_TRACING, &b);
        assert_eq!(at, Some(27));
        assert_eq!(name.as_deref(), Some("lsm_mac"));
        assert_eq!(extra["target_obj_id"], 1);
    }

    #[test]
    fn decode_cgroup_arm() {
        let mut b = [0u8; 48];
        b[0..8].copy_from_slice(&0xABCD_EF01u64.to_ne_bytes());
        b[8..12].copy_from_slice(&8u32.to_ne_bytes()); // cgroup_device
        let (at, _name, extra) = decode_union(BPF_LINK_TYPE_CGROUP, &b);
        assert_eq!(at, Some(8));
        assert_eq!(extra["cgroup_id"], 0xABCD_EF01u64);
    }

    #[test]
    fn decode_netfilter_arm() {
        let mut b = [0u8; 48];
        b[0..4].copy_from_slice(&2u32.to_ne_bytes()); // pf = NFPROTO_IPV4
        b[4..8].copy_from_slice(&3u32.to_ne_bytes()); // hooknum = NF_INET_FORWARD
        b[8..12].copy_from_slice(&(-200i32).to_ne_bytes());
        let (at, _, extra) = decode_union(BPF_LINK_TYPE_NETFILTER, &b);
        assert_eq!(at, None);
        assert_eq!(extra["pf"], 2);
        assert_eq!(extra["hooknum"], 3);
        assert_eq!(extra["priority"], -200);
    }

    #[test]
    fn link_info_words() {
        let mut info = [0u64; 8];
        set_u32(&mut info, 52, 3);
        set_u32(&mut info, 48, 4096);
        assert_eq!(word_u32(&info, 52), 3);
        assert_eq!(word_u32(&info, 48), 4096);
        assert_eq!(cstring(b"/usr/bin/bash\0junk"), "/usr/bin/bash");
    }

    #[test]
    fn a_uprobe_link_gives_one_observation_per_offset() {
        let t = UprobeTargets {
            path: "/nonexistent/libssl.so.3 (deleted)".into(),
            offsets: vec![0x3e2a0, 0x3e400],
            ret: false,
        };
        let obs = uprobe_observations(7, 31, "uprobe_multi", &t, &mut Default::default());
        assert_eq!(obs.len(), 2);
        assert_eq!(obs[0].class, HookClass::Uprobe);
        assert_eq!(obs[0].kernel_ref, KernelRef::Other("uprobe:/nonexistent/libssl.so.3+0x3e2a0".into()));
        assert_eq!(obs[1].raw["offset"], 0x3e400);
        assert_eq!(obs[0].raw["deleted"], true);
        assert_eq!(obs[0].raw["link_id"], 7);
    }

    #[test]
    fn degrades_without_root() {
        if unsafe { libc::getuid() } == 0 {
            return;
        }
        let result = BpfLinkIdr.collect();
        assert!(
            matches!(result, Err(CollectError::Skipped(_))),
            "expected Skipped, got {result:?}"
        );
    }
}
