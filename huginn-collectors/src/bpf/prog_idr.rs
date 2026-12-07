//! BPF program enumeration via GET_NEXT_ID / GET_FD_BY_ID / OBJ_GET_INFO_BY_FD
//! (source group A: prog_idr).
//!
//! Requires root (CAP_BPF or CAP_SYS_ADMIN).  Returns `Skipped` if the first
//! syscall returns EPERM / EACCES, so unprivileged runs degrade cleanly.

use std::collections::HashMap;
use std::mem;
use std::os::unix::io::RawFd;
use std::sync::OnceLock;

use huginn_core::{CollectError, Collector, HookClass, KernelRef, Observed, SourceGroup};
use serde_json::json;

use super::names;
use crate::kmem::btf::Btf;

pub struct BpfProgIdr;

// ── raw bpf() syscall wrappers ────────────────────────────────────────────────

/// Command numbers from include/uapi/linux/bpf.h (v7.1 layout).
const BPF_PROG_GET_NEXT_ID: u32 = 11;
const BPF_PROG_GET_FD_BY_ID: u32 = 13;
const BPF_OBJ_GET_INFO_BY_FD: u32 = 15;
const BPF_BTF_GET_FD_BY_ID: u32 = 19;

/// `union bpf_attr` slices used here.  The union is 128 bytes; we use the
/// smallest overlay that covers each command's fields, zero-padded to 128.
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

/// Matches `struct bpf_prog_info` from include/uapi/linux/bpf.h (v7.1).
/// We only need the first few fields; the rest are zeroed on input so the
/// kernel fills them and we ignore them.
#[repr(C)]
struct BpfProgInfo {
    prog_type: u32,
    id: u32,
    tag: [u8; 8],
    jited_prog_len: u32,
    xlated_prog_len: u32,
    jited_prog_insns: u64,
    xlated_prog_insns: u64,
    load_time: u64,
    created_by_uid: u32,
    nr_map_ids: u32,
    map_ids: u64,
    name: [u8; 16],
    ifindex: u32,
    gpl_compatible: u32,
    netns_dev: u64,
    netns_ino: u64,
    nr_jited_ksyms: u32,
    nr_jited_func_lens: u32,
    jited_ksyms: u64,
    jited_func_lens: u64,
    btf_id: u32,
    func_info_rec_size: u32,
    func_info: u64,
    nr_func_info: u32,
    nr_line_info: u32,
    line_info: u64,
    jited_line_info: u64,
    nr_jited_line_info: u32,
    line_info_rec_size: u32,
    jited_line_info_rec_size: u32,
    nr_prog_tags: u32,
    prog_tags: u64,
    run_time_ns: u64,
    run_cnt: u64,
    recursion_misses: u64,
    verified_insns: u32,
    attach_btf_obj_id: u32,
    attach_btf_id: u32,
    // v7.1 added no new bpf_prog_info fields; padding keeps size stable.
    _pad: [u8; 4],
}

#[repr(C)]
struct BpfAttrObjInfo {
    bpf_fd: u32,
    info_len: u32,
    info: u64, // pointer to BpfProgInfo
    _pad: [u8; 112],
}

fn bpf_syscall(cmd: u32, attr: *mut u8, size: u32) -> libc::c_long {
    unsafe { libc::syscall(libc::SYS_bpf, cmd, attr, size) }
}

fn prog_get_next_id(start_id: u32) -> Result<u32, i32> {
    let mut attr = BpfAttrNextId {
        start_id,
        next_id: 0,
        _pad: [0; 120],
    };
    let r = bpf_syscall(
        BPF_PROG_GET_NEXT_ID,
        &mut attr as *mut _ as *mut u8,
        mem::size_of::<BpfAttrNextId>() as u32,
    );
    if r < 0 {
        Err(unsafe { *libc::__errno_location() })
    } else {
        Ok(attr.next_id)
    }
}

fn prog_get_fd_by_id(id: u32) -> Result<RawFd, i32> {
    let mut attr = BpfAttrGetFd { id, _pad: [0; 124] };
    let r = bpf_syscall(
        BPF_PROG_GET_FD_BY_ID,
        &mut attr as *mut _ as *mut u8,
        mem::size_of::<BpfAttrGetFd>() as u32,
    );
    if r < 0 {
        Err(unsafe { *libc::__errno_location() })
    } else {
        Ok(r as RawFd)
    }
}

fn prog_get_info(fd: RawFd) -> Result<BpfProgInfo, i32> {
    // SAFETY: BpfProgInfo is repr(C) with no padding between fields we use.
    let info: BpfProgInfo = unsafe { mem::zeroed() };
    prog_get_info_into(fd, info)
}

/// Start addresses of the program's JITed image and of each of its BPF-to-BPF
/// subprograms. Each gets its own `bpf_prog_<tag>_<func>` kallsyms symbol under
/// its own tag, but only the program as a whole is in the IDR.
fn prog_get_jited_ksyms(fd: RawFd, nr: u32) -> Result<Vec<u64>, i32> {
    if nr == 0 {
        return Ok(Vec::new());
    }
    let mut ksyms = vec![0u64; nr as usize];
    // SAFETY: as in prog_get_info; only the ksyms array is requested.
    let mut info: BpfProgInfo = unsafe { mem::zeroed() };
    info.nr_jited_ksyms = nr;
    info.jited_ksyms = ksyms.as_mut_ptr() as u64;
    let info = prog_get_info_into(fd, info)?;
    // The kernel reports its own count, which may be smaller than the buffer.
    ksyms.truncate(info.nr_jited_ksyms.min(nr) as usize);
    Ok(ksyms)
}

fn prog_get_info_into(fd: RawFd, mut info: BpfProgInfo) -> Result<BpfProgInfo, i32> {
    let mut attr = BpfAttrObjInfo {
        bpf_fd: fd as u32,
        info_len: mem::size_of::<BpfProgInfo>() as u32,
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

// ── attach target ─────────────────────────────────────────────────────────────

/// `struct bpf_btf_info`: which BTF object an id is (vmlinux or a module's).
#[repr(C)]
#[derive(Default)]
struct BpfBtfInfo {
    btf: u64,
    btf_size: u32,
    id: u32,
    name: u64,
    name_len: u32,
    kernel_btf: u32,
}

/// The name of the kernel BTF object `obj_id`: "vmlinux" or a module's.
fn btf_obj_name(obj_id: u32) -> Option<String> {
    let mut attr = BpfAttrGetFd {
        id: obj_id,
        _pad: [0; 124],
    };
    let fd = bpf_syscall(
        BPF_BTF_GET_FD_BY_ID,
        &mut attr as *mut _ as *mut u8,
        mem::size_of::<BpfAttrGetFd>() as u32,
    );
    if fd < 0 {
        return None;
    }
    let mut name = [0u8; 64];
    let mut info = BpfBtfInfo {
        name: name.as_mut_ptr() as u64,
        name_len: name.len() as u32,
        ..Default::default()
    };
    let mut attr = BpfAttrObjInfo {
        bpf_fd: fd as u32,
        info_len: mem::size_of::<BpfBtfInfo>() as u32,
        info: &mut info as *mut _ as u64,
        _pad: [0; 112],
    };
    let r = bpf_syscall(
        BPF_OBJ_GET_INFO_BY_FD,
        &mut attr as *mut _ as *mut u8,
        mem::size_of::<BpfAttrObjInfo>() as u32,
    );
    unsafe { libc::close(fd as RawFd) };
    if r < 0 || info.kernel_btf == 0 {
        return None;
    }
    let len = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    Some(String::from_utf8_lossy(&name[..len]).into_owned()).filter(|n| !n.is_empty())
}

/// vmlinux's BTF, read once: it doesn't change while the kernel runs.
fn vmlinux_btf() -> Option<&'static Btf> {
    static VMLINUX: OnceLock<Option<Btf>> = OnceLock::new();
    VMLINUX
        .get_or_init(|| Btf::parse(&std::fs::read("/sys/kernel/btf/vmlinux").ok()?).ok())
        .as_ref()
}

/// The kernel function a tracing or LSM program attaches to: its
/// `attach_btf_id` named in the BTF object `attach_btf_obj_id` (vmlinux's
/// or a module's). Module BTF is read again in each scan, as a module can
/// be reloaded with other ids, and kept for the rest of it in `objs`. None
/// when the object can't be told or read.
fn attach_func(obj_id: u32, btf_id: u32, objs: &mut HashMap<u32, BtfObj>) -> Option<String> {
    if obj_id == 0 || btf_id == 0 {
        return None;
    }
    let vmlinux = vmlinux_btf()?;
    let obj = objs
        .entry(obj_id)
        .or_insert_with(|| match btf_obj_name(obj_id).as_deref() {
            Some("vmlinux") => BtfObj::Vmlinux,
            Some(name) => std::fs::read(format!("/sys/kernel/btf/{name}"))
                .ok()
                .and_then(|data| Btf::parse_split(&data, vmlinux).ok())
                .map_or(BtfObj::Unreadable, BtfObj::Module),
            None => BtfObj::Unreadable,
        });
    let btf = match obj {
        BtfObj::Vmlinux => vmlinux,
        BtfObj::Module(btf) => btf,
        // vmlinux's name for a module's id would be another function's
        BtfObj::Unreadable => return None,
    };
    btf.name_of(btf_id).map(str::to_string)
}

/// A kernel BTF object as [`attach_func`] read it
enum BtfObj {
    Vmlinux,
    Module(Btf),
    Unreadable,
}

// ── Collector impl ────────────────────────────────────────────────────────────

impl Collector for BpfProgIdr {
    fn name(&self) -> &'static str {
        "bpf_prog_idr"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::A
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        let mut out = Vec::new();
        let mut id = 0u32;
        let mut module_btf = HashMap::new();
        // run_cnt/run_time_ns only advance while stats are on, so zeros mean nothing otherwise.
        let stats_enabled = std::fs::read_to_string("/proc/sys/kernel/bpf_stats_enabled")
            .is_ok_and(|s| s.trim() == "1");

        loop {
            id = match prog_get_next_id(id) {
                Ok(next) => next,
                Err(libc::ENOENT) => break, // end of list
                Err(libc::EPERM) | Err(libc::EACCES) => {
                    return Err(CollectError::Skipped(
                        "bpf_prog_idr: EPERM (need CAP_BPF or CAP_SYS_ADMIN)".into(),
                    ));
                }
                Err(e) => {
                    return Err(CollectError::Skipped(format!(
                        "bpf_prog_idr: GET_NEXT_ID errno {e}"
                    )));
                }
            };

            let fd = match prog_get_fd_by_id(id) {
                Ok(f) => f,
                // Program disappeared between GET_NEXT_ID and GET_FD_BY_ID — harmless.
                Err(libc::ENOENT) => continue,
                Err(e) => {
                    return Err(CollectError::Skipped(format!(
                        "bpf_prog_idr: GET_FD_BY_ID({id}) errno {e}"
                    )));
                }
            };

            let info = prog_get_info(fd).and_then(|info| {
                let ksyms = prog_get_jited_ksyms(fd, info.nr_jited_ksyms)?;
                Ok((info, ksyms))
            });
            unsafe { libc::close(fd) };
            let (info, jited_ksyms) = match info {
                Ok(i) => i,
                Err(e) => {
                    return Err(CollectError::Skipped(format!(
                        "bpf_prog_idr: OBJ_GET_INFO({id}) errno {e}"
                    )));
                }
            };

            let tag_hex = info.tag.map(|b| format!("{b:02x}")).join("");
            // name is a NUL-terminated string of up to 16 bytes.
            let name_bytes = info
                .name
                .iter()
                .copied()
                .take_while(|&b| b != 0)
                .collect::<Vec<_>>();
            let prog_name = String::from_utf8_lossy(&name_bytes).into_owned();

            let attach_func =
                attach_func(info.attach_btf_obj_id, info.attach_btf_id, &mut module_btf);

            let type_name = names::prog_type(info.prog_type)
                .unwrap_or("unknown")
                .to_string();

            out.push(Observed {
                class: HookClass::BpfProg,
                kernel_ref: KernelRef::BpfProgTag(tag_hex.clone()),
                attach_point: None,
                raw: json!({
                    "id":        id,
                    "tag":       tag_hex,
                    "name":      prog_name,
                    "prog_type": info.prog_type,
                    "prog_type_name": type_name,
                    "run_time_ns":    info.run_time_ns,
                    "run_cnt":        info.run_cnt,
                    "stats_enabled":  stats_enabled,
                    "recursion_misses": info.recursion_misses,
                    "verified_insns": info.verified_insns,
                    "btf_id":    info.btf_id,
                    // Zero for a program attached to another BPF program.
                    "attach_btf_obj_id": info.attach_btf_obj_id,
                    "attach_btf_id": info.attach_btf_id,
                    // The kernel function named by attach_btf_id, when it is one.
                    "attach_func": attach_func,
                    "load_time": info.load_time,
                    "created_by_uid": info.created_by_uid,
                    // Zeroed by the kernel unless the caller may see kernel addresses.
                    "jited_ksyms": jited_ksyms
                        .iter()
                        .map(|a| format!("{a:#x}"))
                        .collect::<Vec<_>>(),
                }),
            });
        }

        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_hex_format() {
        let tag: [u8; 8] = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, 0x02, 0x03];
        let s = tag.map(|b| format!("{b:02x}")).join("");
        assert_eq!(s, "deadbeef00010203");
    }

    /// Non-root: the collector should degrade to Skipped rather than panic.
    #[test]
    fn degrades_without_root() {
        // Skip if running as root (uid 0).
        if unsafe { libc::getuid() } == 0 {
            return;
        }
        let result = BpfProgIdr.collect();
        assert!(
            matches!(result, Err(CollectError::Skipped(_))),
            "expected Skipped, got {result:?}"
        );
    }
}
