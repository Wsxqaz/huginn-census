//! Small `bpf(2)` helpers shared by the collectors that find BPF programs
//! through something other than the program IDR walk: perf event fds,
//! cgroup attachments and bpffs pins.
//!
//! Every call here only reads: it queries, or opens a new fd on an object
//! that already exists and closes it again. Nothing is loaded, attached,
//! pinned or detached.

use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;

const BPF_OBJ_GET: u32 = 7;
const BPF_PROG_GET_NEXT_ID: u32 = 11;
const BPF_PROG_GET_FD_BY_ID: u32 = 13;
const BPF_OBJ_GET_INFO_BY_FD: u32 = 15;
const BPF_PROG_QUERY: u32 = 16;
const BPF_TASK_FD_QUERY: u32 = 20;

/// `BPF_F_QUERY_EFFECTIVE`: the programs that run for a cgroup, its
/// ancestors' included, rather than the ones attached to it directly.
pub const BPF_F_QUERY_EFFECTIVE: u32 = 1;

fn bpf(cmd: u32, attr: &mut [u8]) -> Result<libc::c_long, i32> {
    // SAFETY: attr is a valid, writable buffer of the size passed
    let r = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr.as_mut_ptr(), attr.len() as u32) };
    if r < 0 {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    } else {
        Ok(r)
    }
}

fn owned(fd: libc::c_long) -> OwnedFd {
    // SAFETY: a new fd the kernel just returned, owned from here
    unsafe { OwnedFd::from_raw_fd(fd as RawFd) }
}

/// A new fd on the BPF object pinned at `path` (program, link or map).
pub fn obj_get(path: &Path) -> Result<OwnedFd, i32> {
    let c = CString::new(path.as_os_str().as_encoded_bytes()).map_err(|_| libc::EINVAL)?;
    // union bpf_attr's obj: pathname, bpf_fd, file_flags
    let mut attr = [0u8; 16];
    attr[0..8].copy_from_slice(&(c.as_ptr() as u64).to_ne_bytes());
    bpf(BPF_OBJ_GET, &mut attr).map(owned)
}

/// A new fd on the program with this id.
pub fn prog_fd_by_id(id: u32) -> Result<OwnedFd, i32> {
    let mut attr = [0u8; 16];
    attr[0..4].copy_from_slice(&id.to_ne_bytes());
    bpf(BPF_PROG_GET_FD_BY_ID, &mut attr).map(owned)
}

/// What the collectors here need of a program to merge with the IDR
/// walk's observation of it.
#[derive(Debug, Clone, PartialEq)]
pub struct ProgBrief {
    pub prog_type: u32,
    pub id: u32,
    pub tag: String,
    pub name: String,
}

/// `struct bpf_prog_info` up to `name`: type, id, tag[8], jited_prog_len,
/// xlated_prog_len, jited_prog_insns, xlated_prog_insns, load_time,
/// created_by_uid, nr_map_ids, map_ids, name[16].
const PROG_INFO_LEN: usize = 80;

pub fn prog_brief(fd: &OwnedFd) -> Result<ProgBrief, i32> {
    let mut info = [0u8; PROG_INFO_LEN];
    obj_info(fd, &mut info)?;
    Ok(parse_prog_brief(&info))
}

fn parse_prog_brief(info: &[u8; PROG_INFO_LEN]) -> ProgBrief {
    let u32_at = |o: usize| u32::from_ne_bytes(info[o..o + 4].try_into().unwrap());
    let name: Vec<u8> = info[64..80].iter().copied().take_while(|&b| b != 0).collect();
    ProgBrief {
        prog_type: u32_at(0),
        id: u32_at(4),
        tag: info[8..16].iter().map(|b| format!("{b:02x}")).collect(),
        name: String::from_utf8_lossy(&name).into_owned(),
    }
}

/// The next program id after `start` in the program IDR.
pub fn prog_next_id(start: u32) -> Result<u32, i32> {
    // union bpf_attr's next id: start_id, next_id (out)
    let mut attr = [0u8; 16];
    attr[0..4].copy_from_slice(&start.to_ne_bytes());
    bpf(BPF_PROG_GET_NEXT_ID, &mut attr)?;
    Ok(u32::from_ne_bytes(attr[4..8].try_into().unwrap()))
}

/// The ids of the maps a program uses: `nr_map_ids` at 52 and `map_ids` at
/// 56 of `struct bpf_prog_info`, asked once for the count and once for the
/// ids.
pub fn prog_map_ids(fd: &OwnedFd) -> Result<Vec<u32>, i32> {
    let mut info = [0u8; PROG_INFO_LEN];
    obj_info(fd, &mut info)?;
    let n = u32::from_ne_bytes(info[52..56].try_into().unwrap()) as usize;
    if n == 0 {
        return Ok(Vec::new());
    }
    let mut ids = vec![0u32; n.min(4096)];
    let mut info = [0u8; PROG_INFO_LEN];
    info[52..56].copy_from_slice(&(ids.len() as u32).to_ne_bytes());
    info[56..64].copy_from_slice(&(ids.as_mut_ptr() as u64).to_ne_bytes());
    obj_info(fd, &mut info)?;
    let got = u32::from_ne_bytes(info[52..56].try_into().unwrap()) as usize;
    ids.truncate(got.min(ids.len()));
    Ok(ids)
}

/// `struct bpf_link_info` head: type, id, prog_id.
pub fn link_brief(fd: &OwnedFd) -> Result<(u32, u32, u32), i32> {
    let mut info = [0u8; 16];
    obj_info(fd, &mut info)?;
    let u32_at = |o: usize| u32::from_ne_bytes(info[o..o + 4].try_into().unwrap());
    Ok((u32_at(0), u32_at(4), u32_at(8)))
}

fn obj_info(fd: &OwnedFd, info: &mut [u8]) -> Result<(), i32> {
    // union bpf_attr's info: bpf_fd, info_len, info
    let mut attr = [0u8; 16];
    attr[0..4].copy_from_slice(&(fd.as_raw_fd() as u32).to_ne_bytes());
    attr[4..8].copy_from_slice(&(info.len() as u32).to_ne_bytes());
    attr[8..16].copy_from_slice(&(info.as_mut_ptr() as u64).to_ne_bytes());
    bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr).map(|_| ())
}

/// What a BPF object fd is, from its own fdinfo: `prog_id`, `link_id` or
/// `map_id`, and the id.
pub fn fd_kind(fd: &OwnedFd) -> Option<(&'static str, u32)> {
    let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd())).ok()?;
    parse_fd_kind(&text)
}

fn parse_fd_kind(fdinfo: &str) -> Option<(&'static str, u32)> {
    // A link's fdinfo also has prog_id, so links are looked for first.
    for key in ["link_id", "map_id", "prog_id"] {
        for line in fdinfo.lines() {
            if let Some(v) = line.strip_prefix(key).and_then(|r| r.strip_prefix(':')) {
                if let Ok(id) = v.trim().parse() {
                    return Some((key, id));
                }
            }
        }
    }
    None
}

/// What a perf event fd probes, from `BPF_TASK_FD_QUERY`.
#[derive(Debug, Clone, PartialEq)]
pub struct PerfProbe {
    pub prog_id: u32,
    /// `bpf_task_fd_type`: 0 raw_tracepoint, 1 tracepoint, 2 kprobe,
    /// 3 kretprobe, 4 uprobe, 5 uretprobe.
    pub fd_type: u32,
    /// The function (`sym` or `module:sym`), tracepoint, or the probed file.
    pub name: String,
    /// The offset into the function or file.
    pub offset: u64,
    /// The address, for a kprobe placed by address.
    pub addr: u64,
}

pub const FD_TYPE_NAMES: [&str; 6] = [
    "raw_tracepoint",
    "tracepoint",
    "kprobe",
    "kretprobe",
    "uprobe",
    "uretprobe",
];

/// The probe a process's perf event fd attaches a BPF program to. `None`
/// for one with no BPF program, and on error.
pub fn task_fd_query(pid: u32, fd: u32) -> Option<PerfProbe> {
    let mut buf = [0u8; 4096];
    // union bpf_attr's task_fd_query: pid, fd, flags, buf_len, buf,
    // prog_id (out), fd_type (out), probe_offset (out), probe_addr (out)
    let mut attr = [0u8; 48];
    attr[0..4].copy_from_slice(&pid.to_ne_bytes());
    attr[4..8].copy_from_slice(&fd.to_ne_bytes());
    attr[12..16].copy_from_slice(&(buf.len() as u32).to_ne_bytes());
    attr[16..24].copy_from_slice(&(buf.as_mut_ptr() as u64).to_ne_bytes());
    bpf(BPF_TASK_FD_QUERY, &mut attr).ok()?;
    Some(parse_task_fd_query(&attr, &buf))
}

fn parse_task_fd_query(attr: &[u8; 48], buf: &[u8]) -> PerfProbe {
    let u32_at = |o: usize| u32::from_ne_bytes(attr[o..o + 4].try_into().unwrap());
    let u64_at = |o: usize| u64::from_ne_bytes(attr[o..o + 8].try_into().unwrap());
    let len = (u32_at(12) as usize).min(buf.len());
    PerfProbe {
        prog_id: u32_at(24),
        fd_type: u32_at(28),
        name: String::from_utf8_lossy(&buf[..len])
            .trim_end_matches('\0')
            .to_string(),
        offset: u64_at(32),
        addr: u64_at(40),
    }
}

/// Programs attached to the cgroup `fd` for `attach_type`: the attach
/// flags and the program ids. With [`BPF_F_QUERY_EFFECTIVE`], the ones
/// that run for it, inherited ones included.
pub fn prog_query(fd: RawFd, attach_type: u32, flags: u32) -> Result<(u32, Vec<u32>), i32> {
    let mut ids = vec![0u32; 256];
    // union bpf_attr's query: target_fd, attach_type, query_flags,
    // attach_flags (out), prog_ids, prog_cnt (in: room, out: count)
    let mut attr = [0u8; 64];
    attr[0..4].copy_from_slice(&(fd as u32).to_ne_bytes());
    attr[4..8].copy_from_slice(&attach_type.to_ne_bytes());
    attr[8..12].copy_from_slice(&flags.to_ne_bytes());
    attr[16..24].copy_from_slice(&(ids.as_mut_ptr() as u64).to_ne_bytes());
    attr[24..28].copy_from_slice(&(ids.len() as u32).to_ne_bytes());
    bpf(BPF_PROG_QUERY, &mut attr)?;
    let attach_flags = u32::from_ne_bytes(attr[12..16].try_into().unwrap());
    let n = u32::from_ne_bytes(attr[24..28].try_into().unwrap()) as usize;
    ids.truncate(n.min(256));
    Ok((attach_flags, ids))
}

/// Mount points of every bpffs in a `mountinfo`.
pub fn bpffs_mounts(mountinfo: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let Some(dash) = fields.iter().position(|f| *f == "-") else {
            continue;
        };
        if fields.get(dash + 1) == Some(&"bpf") {
            if let Some(m) = fields.get(4) {
                out.push(unescape(m));
            }
        }
    }
    out
}

/// mountinfo writes space, tab, newline and backslash as `\ooo`.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 4 <= b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 4], 8) {
                out.push(v);
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fd_kind_prefers_link_over_its_prog() {
        let link = "pos:\t0\nflags:\t02000002\nlink_type:\ttracing\nlink_id:\t7\nprog_tag:\t0011223344556677\nprog_id:\t31\n";
        assert_eq!(parse_fd_kind(link), Some(("link_id", 7)));
        let prog = "pos:\t0\nprog_type:\t29\nprog_jited:\t1\nprog_tag:\t0011223344556677\nmemlock:\t4096\nprog_id:\t31\n";
        assert_eq!(parse_fd_kind(prog), Some(("prog_id", 31)));
        assert_eq!(parse_fd_kind("map_type:\t2\nmap_id:\t9\n"), Some(("map_id", 9)));
        assert_eq!(parse_fd_kind("pos:\t0\n"), None);
    }

    #[test]
    fn prog_brief_reads_id_tag_and_name() {
        let mut info = [0u8; PROG_INFO_LEN];
        info[0..4].copy_from_slice(&29u32.to_ne_bytes());
        info[4..8].copy_from_slice(&31u32.to_ne_bytes());
        info[8..16].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0, 1, 2, 3]);
        info[64..72].copy_from_slice(b"sd_fw_in");
        let b = parse_prog_brief(&info);
        assert_eq!(b.prog_type, 29);
        assert_eq!(b.id, 31);
        assert_eq!(b.tag, "deadbeef00010203");
        assert_eq!(b.name, "sd_fw_in");
    }

    #[test]
    fn task_fd_query_reads_its_outputs() {
        let mut attr = [0u8; 48];
        attr[12..16].copy_from_slice(&12u32.to_ne_bytes());
        attr[24..28].copy_from_slice(&44u32.to_ne_bytes());
        attr[28..32].copy_from_slice(&4u32.to_ne_bytes());
        attr[32..40].copy_from_slice(&0x2f0u64.to_ne_bytes());
        let p = parse_task_fd_query(&attr, b"/usr/bin/sh\0");
        assert_eq!(
            p,
            PerfProbe { prog_id: 44, fd_type: 4, name: "/usr/bin/sh".into(), offset: 0x2f0, addr: 0 }
        );
    }

    #[test]
    fn bpffs_mounts_from_mountinfo() {
        let mi = "\
25 1 0:22 / /sys rw,nosuid shared:7 - sysfs sysfs rw
33 25 0:28 / /sys/fs/bpf rw,nosuid,nodev,noexec,relatime shared:13 - bpf bpf rw,mode=700
90 33 0:51 / /run/my\\040bpf rw,relatime - bpf none rw
";
        assert_eq!(bpffs_mounts(mi), vec!["/sys/fs/bpf", "/run/my bpf"]);
    }
}
