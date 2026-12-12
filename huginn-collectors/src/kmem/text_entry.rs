//! Core-kernel function entries that transfer control out of the core kernel.
//!
//! Every hook API leaves a record: ftrace patches the `__fentry__` site and lists
//! it in `enabled_functions`, kprobes sit in `kprobe_table`, static calls in
//! their keys. A function whose entry was overwritten directly leaves none, so
//! this reads the entry itself: for each core-kernel text symbol, the first
//! instructions after an optional `endbr64` and the `__fentry__` slot.
//!
//! Core code can't call or jump into a loadable module by itself: modules link
//! against the kernel, not the other way round. So a control transfer at a core
//! function's entry whose target is module memory, or memory nothing backs, was
//! written at run time. Targets in core text (tail calls, `__fentry__`,
//! `ftrace_caller`) and generated code (ftrace and BPF trampolines, optimized
//! kprobes) are the kernel's own patching and are covered by other collectors.
//!
//! On CPUs with Indirect Target Selection (Intel, mitigated with "Aligned
//! branch/return thunks"), the kernel rewrites an indirect `jmp`/`call *%reg`
//! that would sit in the lower half of a cacheline into a direct one to a
//! `jmp *%reg; int3` thunk it writes into unnamed pages in the module area.
//! Such a thunk only continues the function's own indirect branch, so a
//! transfer to one is not a patch.
//!
//! Before 5.9 kallsyms has no symbol for ftrace's dynamic trampolines (the
//! `ftrace_trampoline` entries under `[__builtin__ftrace]` came then), so on
//! such a kernel (RHEL 8's 4.18) the call ftrace patches into a function with
//! one ops on it goes to unnamed memory. A target that is the `trampoline` of
//! a registered `ftrace_ops` whose filter holds this function is that call:
//! ftrace's own code, whose callback `kmem_ftrace_ops` checks.
//!
//! Only entries are read, and only of core text: a patch deeper in a function,
//! or in a module's own text, is not seen. x86-64 only.

use std::collections::HashMap;

use huginn_core::{CollectError, Collector, HookClass, KernelRef, Observed, SourceGroup};
use serde_json::json;

use super::{Backing, CodeRef, Kmem};

/// Pseudo-modules kallsyms files generated code under.
const GENERATED: &[&str] = &["bpf", "__builtin__ftrace", "__builtin__kprobes"];

/// Symbols whose entry is a patch site by design: static call trampolines,
/// call-padding and CFI preambles, and the call slots inside ftrace's callers.
const SKIP_PREFIXES: &[&str] = &["__SCT__", "__pfx_", "__cfi_"];
const SKIP_NAMES: &[&str] = &["ftrace_call", "ftrace_regs_call", "ftrace_graph_call"];

const CHUNK: u64 = 1 << 20;
const MAX_TEXT: u64 = 256 << 20;
/// Bytes decoded per entry: endbr64 (4) + fentry slot (5) + the longest
/// form below (12).
const WINDOW: usize = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    JmpRel32,
    CallRel32,
    /// `jmp *disp32(%rip)`: the target is read from memory.
    JmpRipIndirect,
    /// `movabs $imm64, %reg; jmp *%reg`.
    MovabsJmp,
    /// `push $imm32; ret`.
    PushRet,
}

impl Kind {
    pub fn describe(self) -> &'static str {
        match self {
            Kind::JmpRel32 => "jmp",
            Kind::CallRel32 => "call",
            Kind::JmpRipIndirect => "jmp *(%rip)",
            Kind::MovabsJmp => "movabs+jmp *%reg",
            Kind::PushRet => "push+ret",
        }
    }
}

/// A control transfer found at an entry, before its target is resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transfer {
    /// Bytes from the symbol's address.
    pub offset: usize,
    pub kind: Kind,
    /// The target, or for `JmpRipIndirect` the address of the pointer.
    pub operand: u64,
}

const ENDBR64: [u8; 4] = [0xf3, 0x0f, 0x1e, 0xfa];
const NOP5: [u8; 5] = [0x0f, 0x1f, 0x44, 0x00, 0x00];

/// Decode the control transfers at a function entry: at the start, after an
/// `endbr64`, and after the `__fentry__` slot (a 5-byte NOP or a call).
/// Stops at the first instruction it doesn't recognize or at an unconditional
/// jump.
pub fn entry_transfers(bytes: &[u8], addr: u64) -> Vec<Transfer> {
    let mut out = Vec::new();
    let mut p = if bytes.starts_with(&ENDBR64) { 4 } else { 0 };
    for _ in 0..2 {
        let rest = &bytes[p.min(bytes.len())..];
        if rest.starts_with(&NOP5) {
            p += 5;
            continue;
        }
        let Some((kind, len, operand)) = decode_one(rest, addr + p as u64) else {
            break;
        };
        out.push(Transfer {
            offset: p,
            kind,
            operand,
        });
        if kind != Kind::CallRel32 {
            break;
        }
        p += len;
    }
    out
}

fn decode_one(b: &[u8], at: u64) -> Option<(Kind, usize, u64)> {
    let i32_at = |o: usize| -> Option<i64> {
        Some(i32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?) as i64)
    };
    match b {
        [0xe9, ..] => Some((Kind::JmpRel32, 5, (at + 5).wrapping_add_signed(i32_at(1)?))),
        [0xe8, ..] => Some((Kind::CallRel32, 5, (at + 5).wrapping_add_signed(i32_at(1)?))),
        [0xff, 0x25, ..] => Some((
            Kind::JmpRipIndirect,
            6,
            (at + 6).wrapping_add_signed(i32_at(2)?),
        )),
        [0x68, _, _, _, _, 0xc3, ..] => Some((Kind::PushRet, 6, i32_at(1)? as u64)),
        // REX.W (+B for r8-r15) movabs, then jmp through the same register.
        [rex @ (0x48 | 0x49), op @ 0xb8..=0xbf, ..] => {
            let reg = op - 0xb8;
            let imm = u64::from_le_bytes(b.get(2..10)?.try_into().ok()?);
            let jmp: &[u8] = if *rex == 0x49 {
                &[0x41, 0xff, 0xe0 + reg]
            } else {
                &[0xff, 0xe0 + reg]
            };
            b[10..]
                .starts_with(jmp)
                .then_some((Kind::MovabsJmp, 10 + jmp.len(), imm))
        }
        _ => None,
    }
}

/// Whether a resolved target is somewhere a core function's entry may go.
fn target_is_expected(t: &CodeRef) -> bool {
    match (&t.backing, t.module.as_deref()) {
        (Backing::Kallsyms, None) => true,
        (Backing::Kallsyms, Some(m)) => GENERATED.contains(&m),
        // A trampoline kallsyms hides under BPF JIT hardening
        (Backing::BpfKsyms, _) => true,
        _ => false,
    }
}

/// Each registered ftrace_ops' trampoline and the function sites its filter
/// patches. Empty if the ops list can't be read: targets are then judged
/// as before.
fn ftrace_trampolines(k: &Kmem) -> HashMap<u64, Vec<u64>> {
    let mut out: HashMap<u64, Vec<u64>> = HashMap::new();
    let Ok((ops, _)) = super::ftrace::walk(k) else {
        return out;
    };
    for o in ops {
        let (Some(tramp), Some(filter)) = (o.trampoline, o.filter) else {
            continue;
        };
        out.entry(tramp.addr).or_default().extend(filter.iter().map(|e| e.ip.addr));
    }
    out
}

/// Whether `dest` is the trampoline of an ftrace_ops that patches the
/// function at `func` (its `__fentry__` site is within the entry read)
pub fn is_ftrace_trampoline(tramps: &HashMap<u64, Vec<u64>>, dest: u64, func: u64) -> bool {
    tramps
        .get(&dest)
        .is_some_and(|ips| ips.iter().any(|&ip| ip >= func && ip < func + WINDOW as u64))
}

/// Whether the kernel writes ITS thunks: the mitigation is on in its
/// "Aligned branch/return thunks" mode (the other modes use retpolines).
fn its_thunks_in_use() -> bool {
    std::fs::read_to_string("/sys/devices/system/cpu/vulnerabilities/indirect_target_selection")
        .is_ok_and(|s| s.contains("Aligned branch"))
}

/// Bytes read for an ITS thunk check: one before the target and the longest
/// thunk (`75 fd 41 ff eX cc`).
const ITS_WINDOW: usize = 7;

/// Whether `b` (one byte before `addr`, then the bytes at it) is an ITS
/// thunk as the kernel's `its_allocate_thunk` writes it: `jmp *%reg; int3`,
/// with a REX.B prefix for r8-r15, wholly in the upper half of a 64-byte
/// cacheline. Under FineIBT-paranoid the thunk starts with `ud; jne .-3`
/// and branches land on the `jne`.
pub fn is_its_thunk(b: &[u8], addr: u64) -> bool {
    let Some((&before, mut at)) = b.split_first() else {
        return false;
    };
    let mut len = 0;
    if at.starts_with(&[0x75, 0xfd]) {
        if before != 0xd6 {
            return false;
        }
        at = &at[2..];
        len += 2;
    }
    if at.first() == Some(&0x41) {
        at = &at[1..];
        len += 1;
    }
    let thunk = matches!(at, [0xff, 0xe0..=0xe7, 0xcc, ..]);
    len += 3;
    let last = addr + len - 1;
    thunk && addr % 64 >= 32 && last % 64 >= 32 && last / 64 == addr / 64
}

fn skipped_symbol(name: &str) -> bool {
    SKIP_NAMES.contains(&name) || SKIP_PREFIXES.iter().any(|p| name.starts_with(p))
}

#[derive(Debug)]
pub struct Patched {
    pub function: String,
    pub addr: u64,
    pub offset: usize,
    pub kind: Kind,
    pub target: CodeRef,
}

pub fn walk(k: &Kmem) -> Result<(Vec<Patched>, Vec<String>), String> {
    let lo = k.global("_stext")?;
    let hi = k.global("_etext")?;
    if hi <= lo || hi - lo > MAX_TEXT {
        return Err(format!(
            "core text {lo:#x}..{hi:#x} has an implausible size"
        ));
    }
    let mut text = vec![0u8; (hi - lo) as usize];
    let mut readable = vec![true; text.len().div_ceil(CHUNK as usize)];
    let mut gaps = Vec::new();
    for (i, chunk) in text.chunks_mut(CHUNK as usize).enumerate() {
        let at = lo + i as u64 * CHUNK;
        if let Err(e) = k.kcore.read(at, chunk) {
            readable[i] = false;
            gaps.push(format!("core text at {at:#x}: {e}"));
        }
    }

    let its = its_thunks_in_use();
    // A thunk never crosses its cacheline, so neither does the read.
    let its_thunk = |dest: u64| {
        let mut b = [0u8; ITS_WINDOW];
        let b = &mut b[..ITS_WINDOW.min(1 + (64 - dest % 64) as usize)];
        its && dest % 64 >= 32 && k.kcore.read(dest - 1, b).is_ok() && is_its_thunk(b, dest)
    };
    let tramps = ftrace_trampolines(k);
    let mut out = Vec::new();
    let mut last = None;
    let syms = k.syms();
    for s in syms.core_text() {
        if s.addr < lo || s.addr >= hi || last == Some(s.addr) || skipped_symbol(&s.name) {
            continue;
        }
        last = Some(s.addr);
        let off = (s.addr - lo) as usize;
        let end = (off + WINDOW).min(text.len());
        if !readable[off / CHUNK as usize] || !readable[(end - 1) / CHUNK as usize] {
            continue;
        }
        for t in entry_transfers(&text[off..end], s.addr) {
            let dest = match t.kind {
                Kind::JmpRipIndirect => match k.kcore.u64(t.operand) {
                    Ok(d) => d,
                    Err(e) => {
                        gaps.push(format!("{}: jump pointer {:#x}: {e}", s.name, t.operand));
                        continue;
                    }
                },
                _ => t.operand,
            };
            let target = k.resolve_code(dest);
            // An ITS thunk continues the function's own indirect branch.
            let its_branch = target.backing == Backing::None && its_thunk(dest);
            // ftrace's call into an unnamed dynamic trampoline (before 5.9)
            let ftrace_call = target.backing == Backing::None
                && is_ftrace_trampoline(&tramps, dest, s.addr);
            if !target_is_expected(&target) && !its_branch && !ftrace_call {
                out.push(Patched {
                    function: s.name.clone(),
                    addr: s.addr,
                    offset: t.offset,
                    kind: t.kind,
                    target,
                });
            }
        }
    }
    Ok((out, gaps))
}

fn observation(p: &Patched) -> Observed {
    Observed {
        class: HookClass::InlineHook,
        kernel_ref: KernelRef::Function(p.function.clone()),
        attach_point: Some(p.function.clone()),
        raw: json!({
            "function":      p.function,
            "function_addr": format!("{:#x}", p.addr),
            "offset":        p.offset,
            "instruction":   p.kind.describe(),
            "target":        p.target.display(),
            "target_ref":    p.target.to_json(),
        }),
    }
}

pub struct KmemTextEntries;

impl Collector for KmemTextEntries {
    fn name(&self) -> &'static str {
        "kmem_text_entries"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::Other
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        self.collect_with_gaps().map(|(o, _)| o)
    }
    fn collect_with_gaps(&self) -> Result<(Vec<Observed>, Vec<String>), CollectError> {
        if !cfg!(target_arch = "x86_64") {
            return Err(CollectError::Skipped(
                "function entry decoding is x86-64 only".into(),
            ));
        }
        let k = super::get()?;
        let (patched, gaps) = walk(k).map_err(CollectError::Skipped)?;
        Ok((patched.iter().map(observation).collect(), gaps))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AT: u64 = 0xffff_ffff_8100_0000;

    fn rel32(op: u8, from: u64, to: u64) -> Vec<u8> {
        let mut v = vec![op];
        v.extend(((to as i64 - (from as i64 + 5)) as i32).to_le_bytes());
        v
    }

    fn pad(mut v: Vec<u8>) -> Vec<u8> {
        v.resize(WINDOW, 0xcc);
        v
    }

    fn target(backing: Backing, module: Option<&str>) -> CodeRef {
        CodeRef {
            addr: 0xffff_ffff_c008_aa40,
            symbol: Some("bpf_trampoline_6442527655".into()),
            module: module.map(str::to_string),
            backing,
        }
    }

    #[test]
    fn hidden_bpf_trampolines_are_expected_targets() {
        assert!(target_is_expected(&target(Backing::Kallsyms, Some("bpf"))));
        assert!(target_is_expected(&target(Backing::BpfKsyms, Some("bpf"))));
        assert!(!target_is_expected(&target(Backing::None, None)));
        assert!(!target_is_expected(&target(
            Backing::ModuleMemoryOnly,
            Some("x")
        )));
    }

    #[test]
    fn ordinary_prologue_has_no_transfer() {
        // endbr64; nop5 (fentry); push %rbp; mov %rsp,%rbp
        let b = pad([&ENDBR64[..], &NOP5, &[0x55, 0x48, 0x89, 0xe5]].concat());
        assert!(entry_transfers(&b, AT).is_empty());
    }

    #[test]
    fn jump_over_the_first_instruction() {
        let b = pad(rel32(0xe9, AT, 0xffff_ffff_c000_1000));
        assert_eq!(
            entry_transfers(&b, AT),
            vec![Transfer {
                offset: 0,
                kind: Kind::JmpRel32,
                operand: 0xffff_ffff_c000_1000
            }]
        );
    }

    #[test]
    fn jump_after_endbr_and_fentry_slot() {
        let mut b = [&ENDBR64[..], &NOP5].concat();
        b.extend(rel32(0xe9, AT + 9, 0xffff_ffff_c000_2000));
        let t = entry_transfers(&pad(b), AT);
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].offset, 9);
        assert_eq!(t[0].operand, 0xffff_ffff_c000_2000);
    }

    #[test]
    fn fentry_call_then_jump_reports_both() {
        let mut b = ENDBR64.to_vec();
        b.extend(rel32(0xe8, AT + 4, 0xffff_ffff_8200_0000));
        b.extend(rel32(0xe9, AT + 9, 0xffff_ffff_c000_3000));
        let t = entry_transfers(&pad(b), AT);
        assert_eq!(
            t.iter().map(|t| (t.offset, t.kind)).collect::<Vec<_>>(),
            vec![(4, Kind::CallRel32), (9, Kind::JmpRel32)]
        );
    }

    #[test]
    fn absolute_forms() {
        // movabs $imm, %rax; jmp *%rax
        let mut b = vec![0x48, 0xb8];
        b.extend(0xffff_ffff_c000_4000u64.to_le_bytes());
        b.extend([0xff, 0xe0]);
        let t = entry_transfers(&pad(b), AT);
        assert_eq!(
            (t[0].kind, t[0].operand),
            (Kind::MovabsJmp, 0xffff_ffff_c000_4000)
        );

        // movabs $imm, %r11; jmp *%r11
        let mut b = vec![0x49, 0xbb];
        b.extend(0xffff_ffff_c000_5000u64.to_le_bytes());
        b.extend([0x41, 0xff, 0xe3]);
        assert_eq!(entry_transfers(&pad(b), AT)[0].kind, Kind::MovabsJmp);

        // movabs without the matching jmp is just a load
        let mut b = vec![0x48, 0xb8];
        b.extend(0xffff_ffff_c000_4000u64.to_le_bytes());
        b.extend([0xff, 0xe1]);
        assert!(entry_transfers(&pad(b), AT).is_empty());

        // push $imm32; ret (sign-extended into kernel space)
        let mut b = vec![0x68];
        b.extend(0xc000_6000u32.to_le_bytes());
        b.push(0xc3);
        let t = entry_transfers(&pad(b), AT);
        assert_eq!(
            (t[0].kind, t[0].operand),
            (Kind::PushRet, 0xffff_ffff_c000_6000)
        );

        // jmp *disp32(%rip): operand is the pointer's address
        let b = pad(vec![0xff, 0x25, 0x10, 0, 0, 0]);
        let t = entry_transfers(&b, AT);
        assert_eq!(
            (t[0].kind, t[0].operand),
            (Kind::JmpRipIndirect, AT + 6 + 0x10)
        );
    }

    /// Lay `thunk` out at `addr` the way `is_its_thunk` reads it.
    fn its_at(before: u8, thunk: &[u8]) -> Vec<u8> {
        let mut b = vec![before];
        b.extend(thunk);
        b.resize(ITS_WINDOW, 0xcc);
        b
    }

    #[test]
    fn ftrace_trampoline_only_for_the_functions_its_ops_patches() {
        let tramps = HashMap::from([(0xffff_ffff_c08d_a000, vec![0xffff_ffff_8140_0004])]);
        // security_bprm_check at ..400000, fentry after endbr64
        assert!(is_ftrace_trampoline(&tramps, 0xffff_ffff_c08d_a000, 0xffff_ffff_8140_0000));
        // the same trampoline called from a function the ops doesn't patch
        assert!(!is_ftrace_trampoline(&tramps, 0xffff_ffff_c08d_a000, 0xffff_ffff_8150_0000));
        // another unnamed target from the patched function
        assert!(!is_ftrace_trampoline(&tramps, 0xffff_ffff_c099_0000, 0xffff_ffff_8140_0000));
    }

    #[test]
    fn its_thunks() {
        // From a Fedora 44 guest on an Intel host: bpf_dispatcher_nop_func's
        // `jmp *%rdx` became `jmp 0xffffffffc020027a`, open_related_ns's
        // `call *%rax` `call 0xffffffffc02037e3`.
        let page = 0xffff_ffff_c020_0000;
        assert!(is_its_thunk(
            &its_at(0xcc, &[0xff, 0xe2, 0xcc]),
            page + 0x27a
        ));
        assert!(is_its_thunk(
            &its_at(0xcc, &[0xff, 0xe0, 0xcc]),
            page + 0x37e3
        ));
        // Through r8-r15: REX.B, 4 bytes
        assert!(is_its_thunk(
            &its_at(0xcc, &[0x41, 0xff, 0xe3, 0xcc]),
            page + 0x157b
        ));
        // FineIBT-paranoid: ud; jne .-3; jmp *%rax; int3, entered at the jne
        assert!(is_its_thunk(
            &its_at(0xd6, &[0x75, 0xfd, 0xff, 0xe0, 0xcc]),
            page + 0x21
        ));
        assert!(!is_its_thunk(
            &its_at(0x90, &[0x75, 0xfd, 0xff, 0xe0, 0xcc]),
            page + 0x21
        ));

        // Lower half of a cacheline: the kernel never puts one there.
        assert!(!is_its_thunk(
            &its_at(0xcc, &[0xff, 0xe2, 0xcc]),
            page + 0x240
        ));
        // Running into the next cacheline.
        assert!(!is_its_thunk(
            &its_at(0xcc, &[0xff, 0xe2, 0xcc]),
            page + 0x27e
        ));
        // jmp *%reg not followed by int3, a call through a register, other code.
        assert!(!is_its_thunk(
            &its_at(0xcc, &[0xff, 0xe2, 0x90]),
            page + 0x27a
        ));
        assert!(!is_its_thunk(
            &its_at(0xcc, &[0xff, 0xd2, 0xcc]),
            page + 0x27a
        ));
        assert!(!is_its_thunk(
            &its_at(0xcc, &[0x55, 0x48, 0x89, 0xe5]),
            page + 0x27a
        ));
        assert!(!is_its_thunk(&[], page + 0x27a));
    }

    #[test]
    fn short_window_does_not_panic() {
        assert!(entry_transfers(&[0xe9, 0x00], AT).is_empty());
        assert!(entry_transfers(&ENDBR64, AT).is_empty());
        assert!(entry_transfers(&[], AT).is_empty());
    }

    fn code(module: Option<&str>, backing: Backing) -> CodeRef {
        CodeRef {
            addr: 0xffff_ffff_c000_1000,
            symbol: Some("x".into()),
            module: module.map(String::from),
            backing,
        }
    }

    #[test]
    fn only_module_or_unbacked_targets_count() {
        assert!(target_is_expected(&code(None, Backing::Kallsyms)));
        assert!(target_is_expected(&code(
            Some("__builtin__ftrace"),
            Backing::Kallsyms
        )));
        assert!(target_is_expected(&code(Some("bpf"), Backing::Kallsyms)));
        assert!(!target_is_expected(&code(Some("evil"), Backing::Kallsyms)));
        assert!(!target_is_expected(&code(
            Some("evil"),
            Backing::ModuleMemoryOnly
        )));
        assert!(!target_is_expected(&code(None, Backing::None)));
    }

    #[test]
    fn patch_sites_by_design_are_skipped() {
        assert!(skipped_symbol("__SCT__tp_func_sched_switch"));
        assert!(skipped_symbol("__pfx_do_unlinkat"));
        assert!(skipped_symbol("ftrace_regs_call"));
        assert!(!skipped_symbol("security_socket_connect"));
    }

    #[test]
    fn observation_keys_on_the_function() {
        let o = observation(&Patched {
            function: "security_socket_connect".into(),
            addr: AT,
            offset: 0,
            kind: Kind::JmpRel32,
            target: code(Some("evil"), Backing::Kallsyms),
        });
        assert_eq!(o.class, HookClass::InlineHook);
        assert_eq!(
            o.kernel_ref,
            KernelRef::Function("security_socket_connect".into())
        );
        assert_eq!(o.raw["target"], "x [evil]");
        assert_eq!(o.raw["target_ref"]["module"], "evil");
        assert_eq!(o.raw["instruction"], "jmp");
    }

    #[test]
    fn collects_or_skips() {
        match KmemTextEntries.collect() {
            Ok(_) | Err(CollectError::Skipped(_)) => {}
            Err(CollectError::Failed(e)) => panic!("unexpected Failed: {e}"),
        }
    }
}
