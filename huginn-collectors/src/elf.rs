//! Just enough ELF64 to name the function at a file offset: what a uprobe
//! on `/usr/lib/x86_64-linux-gnu/libssl.so.3:0x3e2a0` is on (`SSL_write`).
//!
//! The file is only read. Symbols come from `.symtab` when the file has
//! one and `.dynsym` otherwise (shared libraries keep their exports there
//! when stripped). Go binaries keep `.symtab` unless built with `-s`.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Bigger files are not read: a symbol table is never this large, and a
/// uprobe on a multi-gigabyte file is not worth reading it whole for.
pub const MAX_FILE: u64 = 512 << 20;

#[derive(Debug, Clone, PartialEq)]
pub struct Symbol {
    pub name: String,
    /// The probe's offset from the symbol's start.
    pub offset: u64,
}

struct Seg {
    offset: u64,
    vaddr: u64,
    filesz: u64,
}

struct Sym {
    value: u64,
    size: u64,
    name: String,
}

/// The function containing the file offset `off` of the ELF file at `path`.
pub fn symbol_at(path: &Path, off: u64) -> Option<Symbol> {
    let mut f = File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    if len > MAX_FILE {
        return None;
    }
    let mut data = Vec::new();
    f.seek(SeekFrom::Start(0)).ok()?;
    f.read_to_end(&mut data).ok()?;
    symbol_in(&data, off)
}

fn u16_at(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(o..o + 2)?.try_into().ok()?))
}
fn u32_at(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(o..o + 4)?.try_into().ok()?))
}
fn u64_at(d: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(d.get(o..o + 8)?.try_into().ok()?))
}

fn cstr(d: &[u8], o: usize) -> Option<String> {
    let rest = d.get(o..)?;
    let end = rest.iter().position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&rest[..end]).into_owned())
}

/// ELF64 little-endian only (x86-64, arm64).
pub fn symbol_in(d: &[u8], off: u64) -> Option<Symbol> {
    if d.get(0..4)? != b"\x7fELF" || *d.get(4)? != 2 || *d.get(5)? != 1 {
        return None;
    }
    let phoff = u64_at(d, 0x20)? as usize;
    let shoff = u64_at(d, 0x28)? as usize;
    let phentsize = u16_at(d, 0x36)? as usize;
    let phnum = u16_at(d, 0x38)? as usize;
    let shentsize = u16_at(d, 0x3a)? as usize;
    let shnum = u16_at(d, 0x3c)? as usize;

    // File offset → virtual address, through the loadable segment holding it
    let segs: Vec<Seg> = (0..phnum)
        .filter_map(|i| {
            let p = phoff + i * phentsize;
            (u32_at(d, p)? == 1).then_some(())?; // PT_LOAD
            Some(Seg {
                offset: u64_at(d, p + 8)?,
                vaddr: u64_at(d, p + 16)?,
                filesz: u64_at(d, p + 32)?,
            })
        })
        .collect();
    let seg = segs
        .iter()
        .find(|s| off >= s.offset && off < s.offset + s.filesz)?;
    let vaddr = off - seg.offset + seg.vaddr;

    // Sections: .symtab (type 2) preferred over .dynsym (type 11)
    let section = |i: usize| -> Option<(u32, usize, usize, u32, usize)> {
        let s = shoff + i * shentsize;
        Some((
            u32_at(d, s + 4)?,
            u64_at(d, s + 0x18)? as usize,
            u64_at(d, s + 0x20)? as usize,
            u32_at(d, s + 0x28)?,
            u64_at(d, s + 0x38)? as usize,
        ))
    };
    let mut best: Option<Sym> = None;
    for wanted in [2u32, 11] {
        for i in 0..shnum {
            let Some((ty, offset, size, link, entsize)) = section(i) else {
                continue;
            };
            if ty != wanted || entsize == 0 {
                continue;
            }
            let Some((_, stroff, _, _, _)) = section(link as usize) else {
                continue;
            };
            for e in (offset..offset + size).step_by(entsize) {
                let Some(info) = d.get(e + 4) else { break };
                // STT_FUNC
                if info & 0xf != 2 {
                    continue;
                }
                let (Some(name), Some(value), Some(sz)) =
                    (u32_at(d, e), u64_at(d, e + 8), u64_at(d, e + 16))
                else {
                    continue;
                };
                let inside = vaddr >= value && (vaddr < value + sz || sz == 0 && vaddr == value);
                if !inside || best.as_ref().is_some_and(|b| b.value >= value) {
                    continue;
                }
                if let Some(name) = cstr(d, stroff + name as usize).filter(|n| !n.is_empty()) {
                    best = Some(Sym { value, size: sz, name });
                }
            }
        }
        if best.is_some() {
            break;
        }
    }
    let b = best?;
    let _ = b.size;
    Some(Symbol {
        // Versioned exports read `SSL_write@@OPENSSL_3.0.0` in some tables
        name: b.name.split('@').next().unwrap_or(&b.name).to_string(),
        offset: vaddr - b.value,
    })
}

/// What a probe on this function can see, for the functions that matter:
/// TLS plaintext, authentication secrets, or a shell's input.
pub fn capability(sym: &str) -> Option<&'static str> {
    const TLS: &[&str] = &[
        "SSL_write",
        "SSL_write_ex",
        "SSL_read",
        "SSL_read_ex",
        "SSL_peek",
        "SSL_peek_ex",
        "gnutls_record_send",
        "gnutls_record_send2",
        "gnutls_record_recv",
        "PR_Write",
        "PR_Read",
        "PR_Send",
        "PR_Recv",
        "crypto/tls.(*Conn).Write",
        "crypto/tls.(*Conn).Read",
    ];
    if TLS.contains(&sym)
        || sym.contains("rustls") && (sym.contains("Writer") || sym.contains("Reader"))
        || sym.starts_with("boringssl_") && (sym.contains("write") || sym.contains("read"))
    {
        return Some("tls_plaintext");
    }
    if sym.starts_with("pam_") {
        return Some("authentication");
    }
    if sym == "readline" || sym == "rl_getc" {
        return Some("shell_input");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_a_function_in_this_test_binary() {
        // symbol_in's own address, turned into a file offset through the
        // mapping of the test binary that holds it
        let addr = symbol_in as usize as u64;
        let exe = std::fs::canonicalize("/proc/self/exe").unwrap();
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        let off = maps
            .lines()
            .filter(|l| l.ends_with(exe.to_str().unwrap()))
            .find_map(|l| {
                let mut f = l.split_whitespace();
                let (lo, hi) = f.next()?.split_once('-')?;
                let (lo, hi) = (u64::from_str_radix(lo, 16).ok()?, u64::from_str_radix(hi, 16).ok()?);
                let file_off = u64::from_str_radix(f.nth(1)?, 16).ok()?;
                (addr >= lo && addr < hi).then(|| addr - lo + file_off)
            })
            .expect("symbol_in is in a mapping of the test binary");
        let sym = symbol_at(&exe, off).expect("the test binary has a symbol table");
        assert!(sym.name.contains("symbol_in"), "{sym:?}");
        assert_eq!(sym.offset, 0);
    }

    #[test]
    fn rejects_what_isnt_elf64() {
        assert_eq!(symbol_in(b"#!/bin/sh\n", 0), None);
        assert_eq!(symbol_in(b"\x7fELF\x01\x01", 0), None);
    }

    #[test]
    fn classes_what_a_probe_sees() {
        assert_eq!(capability("SSL_write"), Some("tls_plaintext"));
        assert_eq!(capability("crypto/tls.(*Conn).Write"), Some("tls_plaintext"));
        assert_eq!(
            capability("<rustls::conn::Writer as std::io::Write>::write"),
            Some("tls_plaintext")
        );
        assert_eq!(capability("pam_authenticate"), Some("authentication"));
        assert_eq!(capability("readline"), Some("shell_input"));
        assert_eq!(capability("malloc"), None);
    }
}
