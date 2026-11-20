//! BPF program enumeration via /proc/kallsyms (source group B: bpf_kallsyms list).
//!
//! The JIT compiler registers a symbol for each compiled BPF program in the
//! kernel's symbol table.  The symbol name encodes the prog_tag:
//!   `bpf_prog_<16hexchars>_<func_name>`
//!
//! This gives us an independent view of live BPF programs: the same tag that
//! group A reads from prog_idr, without touching the IDR at all.  A program
//! visible here but absent from group A is a strong evasion signal (IDR
//! manipulation).
//!
//! Requires root or `kptr_restrict < 2` for addresses (addresses are zeroed
//! when kptr_restrict=2, but symbol names are always present).  Addresses are
//! kept so a BPF-to-BPF subprogram's symbol, which carries the subprogram's own
//! tag, can be matched to its program's `jited_ksyms` from group A.
//! Returns `Skipped` if the file is not readable.
//!
//! # JIT-off caveat
//! When `net.core.bpf_jit_enable=0`, BPF progs are interpreted and produce
//! no kallsyms symbols.  In that case the collector returns Ok([]).  The
//! inconsistency checker uses `groups_with_obs` to avoid flagging A-only hooks
//! as Inconsistent when group B simply found nothing.

use std::fs;
use std::io;

use huginn_core::{CollectError, Collector, HookClass, KernelRef, Observed, SourceGroup};
use serde_json::json;

pub struct BpfKallsyms;

impl Collector for BpfKallsyms {
    fn name(&self) -> &'static str {
        "bpf_kallsyms"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::B
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        let text = fs::read_to_string("/proc/kallsyms").map_err(|e| {
            if e.kind() == io::ErrorKind::PermissionDenied {
                CollectError::Skipped("kallsyms: permission denied".into())
            } else {
                CollectError::Failed(e)
            }
        })?;
        Ok(parse_kallsyms(&text))
    }
}

/// Parse `/proc/kallsyms` and return one `Observed` per BPF prog symbol.
///
/// Symbol format: `addr  type  bpf_prog_<16hexchars>[_<func_name>]  [bpf]`.
/// Programs loaded without a name get the bare `bpf_prog_<tag>` form.
pub(crate) fn parse_kallsyms(text: &str) -> Vec<Observed> {
    let mut out = Vec::new();
    for line in text.lines() {
        // Fields are whitespace-separated: addr type sym [module]
        let mut fields = line.split_whitespace();
        let Some(addr) = fields.next() else { continue };
        let Ok(addr) = u64::from_str_radix(addr, 16) else {
            continue;
        };
        let _typ = fields.next();
        let Some(sym) = fields.next() else { continue };

        let Some(rest) = sym.strip_prefix("bpf_prog_") else {
            continue;
        };
        let Some(tag_hex) = rest.get(..16) else {
            continue;
        };
        if !tag_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let prog_name = match &rest[16..] {
            "" => "",
            after => match after.strip_prefix('_') {
                Some(name) => name,
                None => continue,
            },
        };

        out.push(Observed {
            class: HookClass::BpfProg,
            kernel_ref: KernelRef::BpfProgTag(tag_hex.to_string()),
            attach_point: None,
            raw: json!({
                "sym":       sym,
                "prog_name": prog_name,
                // Zero when kptr_restrict hides addresses.
                "addr":      format!("{addr:#x}"),
            }),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
ffffffff81000000 T _stext
ffffffffc0a12345 t bpf_prog_deadbeef00112233_cgroup_skb_egress
ffffffffc0b12345 t bpf_prog_aabbccdd11223344_sys_enter_execve
ffffffff8200abcd t some_other_func
ffffffffc0c00000 t bpf_prog_tooshort
ffffffffc0d00000 t bpf_prog_notallhex_123456789_prog
";

    #[test]
    fn parses_two_bpf_prog_symbols() {
        let obs = parse_kallsyms(SAMPLE);
        assert_eq!(obs.len(), 2);
    }

    #[test]
    fn tag_extracted_correctly() {
        let obs = parse_kallsyms(SAMPLE);
        assert_eq!(
            obs[0].kernel_ref,
            KernelRef::BpfProgTag("deadbeef00112233".into())
        );
        assert_eq!(obs[0].raw["prog_name"], "cgroup_skb_egress");
        assert_eq!(obs[0].raw["addr"], "0xffffffffc0a12345");
        assert_eq!(
            obs[0].raw["sym"],
            "bpf_prog_deadbeef00112233_cgroup_skb_egress"
        );
    }

    #[test]
    fn short_tag_skipped() {
        // "bpf_prog_tooshort" has no valid 16-hex + '_' suffix
        let obs = parse_kallsyms("ffffffffc0 t bpf_prog_tooshort\n");
        assert!(obs.is_empty());
    }

    #[test]
    fn unnamed_prog_parsed() {
        let obs = parse_kallsyms("ffffffffc0 t bpf_prog_0123456789abcdef\t[bpf]\n");
        assert_eq!(obs.len(), 1);
        assert_eq!(
            obs[0].kernel_ref,
            KernelRef::BpfProgTag("0123456789abcdef".into())
        );
        assert_eq!(obs[0].raw["prog_name"], "");
    }

    #[test]
    fn non_hex_tag_skipped() {
        let obs = parse_kallsyms("ffffffffc0 t bpf_prog_notallhex_123456789_prog\n");
        assert!(obs.is_empty());
    }

    #[test]
    fn live_collector_degrades_gracefully() {
        match BpfKallsyms.collect() {
            Ok(_) | Err(CollectError::Skipped(_)) => {}
            Err(CollectError::Failed(e)) => panic!("unexpected Failed: {e}"),
        }
    }
}
