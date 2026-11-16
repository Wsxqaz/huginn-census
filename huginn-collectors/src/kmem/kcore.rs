//! Read-only access to kernel virtual memory through `/proc/kcore`.
//!
//! `/proc/kcore` is an ELF core file whose PT_LOAD segments map kernel virtual
//! addresses (direct map, vmalloc, module area, kernel text) to file offsets
//! (fs/proc/kcore.c). Reading it needs CAP_SYS_RAWIO and is refused under
//! `lockdown=confidentiality`. Nothing here writes to the kernel.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

const PT_LOAD: u32 = 1;

/// Kernel pointers on x86-64 and arm64 all have the top bits set.
pub const KERNEL_SPACE_START: u64 = 0xffff_8000_0000_0000;

#[derive(Debug, Clone, Copy)]
struct Segment {
    vaddr: u64,
    size: u64,
    offset: u64,
}

pub struct Kcore {
    file: File,
    segments: Vec<Segment>,
}

impl Kcore {
    pub fn open(path: &str) -> io::Result<Kcore> {
        let file = File::open(path)?;
        let mut ehdr = [0u8; 64];
        file.read_exact_at(&mut ehdr, 0)?;
        let segments = parse_segments(&ehdr, |off, buf| file.read_exact_at(buf, off))?;
        Ok(Kcore { file, segments })
    }

    fn translate(&self, addr: u64, len: usize) -> Option<u64> {
        self.segments.iter().find_map(|s| {
            let end = addr.checked_add(len as u64)?;
            (addr >= s.vaddr && end <= s.vaddr + s.size).then(|| s.offset + (addr - s.vaddr))
        })
    }

    /// Read `buf.len()` bytes at kernel virtual address `addr`.
    pub fn read(&self, addr: u64, buf: &mut [u8]) -> io::Result<()> {
        if addr < KERNEL_SPACE_START {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{addr:#x} is not a kernel address"),
            ));
        }
        let off = self.translate(addr, buf.len()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{addr:#x} is not mapped in /proc/kcore"),
            )
        })?;
        self.file.read_exact_at(buf, off)
    }

    pub fn u64(&self, addr: u64) -> io::Result<u64> {
        let mut b = [0u8; 8];
        self.read(addr, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    pub fn u32(&self, addr: u64) -> io::Result<u32> {
        let mut b = [0u8; 4];
        self.read(addr, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    pub fn read_u8(&self, addr: u64) -> io::Result<u8> {
        let mut b = [0u8; 1];
        self.read(addr, &mut b)?;
        Ok(b[0])
    }

    pub fn u16(&self, addr: u64) -> io::Result<u16> {
        let mut b = [0u8; 2];
        self.read(addr, &mut b)?;
        Ok(u16::from_le_bytes(b))
    }

    /// A NUL-terminated string of at most `max` bytes, read in one go
    /// (for fixed arrays like `module.name`).
    pub fn cstr_array(&self, addr: u64, max: usize) -> io::Result<String> {
        let mut b = vec![0u8; max];
        self.read(addr, &mut b)?;
        let end = b.iter().position(|&c| c == 0).unwrap_or(max);
        Ok(String::from_utf8_lossy(&b[..end]).into_owned())
    }

    /// A NUL-terminated string behind a `char *`, up to `max` bytes. Read in small
    /// chunks so a short string near the end of a mapping still reads.
    pub fn cstr_ptr(&self, addr: u64, max: usize) -> io::Result<String> {
        let mut out = Vec::new();
        let mut chunk = [0u8; 32];
        while out.len() < max {
            self.read(addr + out.len() as u64, &mut chunk)?;
            if let Some(end) = chunk.iter().position(|&c| c == 0) {
                out.extend_from_slice(&chunk[..end]);
                return Ok(String::from_utf8_lossy(&out).into_owned());
            }
            out.extend_from_slice(&chunk);
        }
        out.truncate(max);
        Ok(String::from_utf8_lossy(&out).into_owned())
    }
}

/// Parse the PT_LOAD segments of an ELF64 little-endian core header.
fn parse_segments(
    ehdr: &[u8; 64],
    read_at: impl Fn(u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<Vec<Segment>> {
    let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidData, format!("kcore: {what}"));
    if &ehdr[0..4] != b"\x7fELF" || ehdr[4] != 2 || ehdr[5] != 1 {
        return Err(bad("not an ELF64 little-endian core"));
    }
    let phoff = u64::from_le_bytes(ehdr[32..40].try_into().unwrap());
    let phentsize = u16::from_le_bytes([ehdr[54], ehdr[55]]) as usize;
    let phnum = u16::from_le_bytes([ehdr[56], ehdr[57]]) as usize;
    if phentsize < 56 || phnum == 0 {
        return Err(bad("no program headers"));
    }
    let mut phdrs = vec![0u8; phentsize * phnum];
    read_at(phoff, &mut phdrs)?;
    let mut segments = Vec::new();
    for ph in phdrs.chunks(phentsize) {
        let u64_at = |o: usize| u64::from_le_bytes(ph[o..o + 8].try_into().unwrap());
        let p_type = u32::from_le_bytes(ph[0..4].try_into().unwrap());
        if p_type != PT_LOAD {
            continue;
        }
        segments.push(Segment {
            offset: u64_at(8),
            vaddr: u64_at(16),
            size: u64_at(32),
        });
    }
    Ok(segments)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn core_with(segs: &[(u32, u64, u64, u64)]) -> Vec<u8> {
        let mut f = vec![0u8; 64];
        f[0..4].copy_from_slice(b"\x7fELF");
        f[4] = 2;
        f[5] = 1;
        f[32..40].copy_from_slice(&64u64.to_le_bytes());
        f[54..56].copy_from_slice(&56u16.to_le_bytes());
        f[56..58].copy_from_slice(&(segs.len() as u16).to_le_bytes());
        for &(ty, offset, vaddr, size) in segs {
            let mut ph = vec![0u8; 56];
            ph[0..4].copy_from_slice(&ty.to_le_bytes());
            ph[8..16].copy_from_slice(&offset.to_le_bytes());
            ph[16..24].copy_from_slice(&vaddr.to_le_bytes());
            ph[32..40].copy_from_slice(&size.to_le_bytes());
            f.extend(ph);
        }
        f
    }

    #[test]
    fn maps_addresses_through_load_segments() {
        let file = core_with(&[
            (4, 0, 0, 0), // PT_NOTE, ignored
            (PT_LOAD, 0x1000, 0xffff_ffff_8100_0000, 0x2000),
        ]);
        let ehdr: [u8; 64] = file[..64].try_into().unwrap();
        let segs = parse_segments(&ehdr, |off, buf| {
            buf.copy_from_slice(&file[off as usize..off as usize + buf.len()]);
            Ok(())
        })
        .unwrap();
        let k = Kcore {
            file: File::open("/dev/null").unwrap(),
            segments: segs,
        };
        assert_eq!(k.translate(0xffff_ffff_8100_0010, 8), Some(0x1010));
        assert_eq!(
            k.translate(0xffff_ffff_8100_1ffc, 8),
            None,
            "crosses the end"
        );
        assert_eq!(k.translate(0xffff_ffff_8000_0000, 8), None);
    }

    #[test]
    fn rejects_non_elf() {
        let ehdr = [0u8; 64];
        assert!(parse_segments(&ehdr, |_, _| Ok(())).is_err());
    }

    #[test]
    fn refuses_user_addresses() {
        let k = Kcore {
            file: File::open("/dev/null").unwrap(),
            segments: vec![],
        };
        assert!(k.u64(0x1000).is_err());
    }
}
