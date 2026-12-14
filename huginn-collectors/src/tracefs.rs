//! Tracefs collectors: enabled_functions, dynamic_events, kprobes/list.
//!
//! All three files live under the tracefs mount (tried at
//! /sys/kernel/tracing, then /sys/kernel/debug/tracing).  The whole
//! directory tree requires root (mode 0700 on the mount root); each
//! collector returns `Skipped` on EACCES/EPERM.
//!
//! Three public structs exported here, each implementing `Collector`:
//!   - `EnabledFunctions`  — ftrace direct-call trampoline table (source group E)
//!   - `DynamicEvents`     — kprobe/uprobe/fprobe event registrations (group Other)
//!   - `KprobesList`       — debugfs kprobes/list (BPF perf_event kprobes, group Other)

use std::fs;
use std::io;

use huginn_core::{CollectError, Collector, HookClass, KernelRef, Observed, SourceGroup};
use serde_json::json;

// ── tracefs root discovery ────────────────────────────────────────────────

const TRACEFS_ROOTS: &[&str] = &["/sys/kernel/tracing", "/sys/kernel/debug/tracing"];

fn tracefs_root() -> Option<&'static str> {
    TRACEFS_ROOTS
        .iter()
        .copied()
        .find(|root| fs::metadata(root).is_ok())
}

fn read_tracefs(rel: &str) -> Result<String, CollectError> {
    let root = tracefs_root().ok_or_else(|| CollectError::Skipped("tracefs not mounted".into()))?;
    let path = format!("{root}/{rel}");
    fs::read_to_string(&path).map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied {
            CollectError::Skipped(format!("tracefs: {path}: permission denied (need root)"))
        } else if e.kind() == io::ErrorKind::NotFound {
            CollectError::Skipped(format!("tracefs: {path}: not found"))
        } else {
            CollectError::Failed(e)
        }
    })
}

// ── EnabledFunctions ─────────────────────────────────────────────────────

/// Reads `enabled_functions` (kernel/trace/ftrace.c `t_show`).
///
/// One line per patched function, with tab-separated details on the same line,
/// and only the direct-call target on a continuation line:
/// ```text
/// sym[ [mod]] (refcnt) [R][I][D][O][M]\ttramp: tramp (callback) ->tramp_func
/// sym (refcnt) ...\ttramp: ERROR!
/// sym (refcnt) ...\tops: ops (callback)
/// \tdirect-->target
/// \tdirect(jmp)-->target
/// ```
/// Each function produces one `Observed` with class `Ftrace`, group `E`, and
/// `kernel_ref = KernelRef::Function(sym)`.
pub struct EnabledFunctions;

impl Collector for EnabledFunctions {
    fn name(&self) -> &'static str {
        "tracefs_enabled_functions"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::E
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        let text = read_tracefs("enabled_functions")?;
        Ok(parse_enabled_functions(&text))
    }
}

pub(crate) fn parse_enabled_functions(text: &str) -> Vec<Observed> {
    let mut out = Vec::new();
    let mut current: Option<EfEntry> = None;

    for line in text.lines() {
        if let Some(rest) = line.strip_prefix('\t') {
            // Continuation line belonging to the current entry.
            if let Some(ref mut entry) = current {
                if let Some(sym) = rest.strip_prefix("direct-->") {
                    entry.direct_targets.push((sym.to_string(), false));
                } else if let Some(sym) = rest.strip_prefix("direct(jmp)-->") {
                    entry.direct_targets.push((sym.to_string(), true));
                }
            }
        } else {
            if let Some(e) = current.take() {
                out.push(entry_to_observed(e));
            }
            if !line.is_empty() {
                current = Some(parse_ef_line(line));
            }
        }
    }
    if let Some(e) = current.take() {
        out.push(entry_to_observed(e));
    }
    out
}

#[derive(Default)]
struct EfEntry {
    sym: String,
    module: Option<String>,
    refcnt: Option<u32>,
    flags: String,
    /// Trampoline address or symbol, from `tramp: X (...)`.
    tramp_addr: Option<String>,
    /// The ftrace_ops callback the kernel names, from `tramp: X (callback)` or
    /// `ops: X (callback)`.
    callback: Option<String>,
    /// Function the trampoline calls, from `->sym`.
    tramp_sym: Option<String>,
    direct_targets: Vec<(String, bool)>, // (sym, is_jmp)
}

/// Parse `sym[ [mod]] (refcnt) flags` plus any tab-separated `tramp:`/`ops:` fields.
fn parse_ef_line(line: &str) -> EfEntry {
    let mut entry = EfEntry::default();
    let mut fields = line.split('\t');
    let head = fields.next().unwrap_or("").trim_end();

    let (name, counts) = head.split_once(" (").unwrap_or((head, ""));
    match name.split_once(" [") {
        Some((sym, module)) => {
            entry.sym = sym.to_string();
            entry.module = Some(module.trim_end_matches(']').to_string());
        }
        None => entry.sym = name.to_string(),
    }
    if let Some((refcnt, flags)) = counts.split_once(')') {
        entry.refcnt = refcnt.trim().parse().ok();
        entry.flags = flags.trim().to_string();
    }

    for field in fields {
        let field = field.trim();
        let (detail, kind) = if let Some(d) = field.strip_prefix("tramp: ") {
            (d, "tramp")
        } else if let Some(d) = field.strip_prefix("ops: ") {
            (d, "ops")
        } else {
            continue;
        };
        // "X (callback) ->tramp_func"; the callback can contain " [mod]" itself.
        let (detail, arrow) = match detail.split_once(" ->") {
            Some((d, a)) => (d, Some(a.trim().to_string())),
            None => (detail, None),
        };
        let (addr, callback) = match detail.split_once(" (") {
            Some((a, cb)) => (a, cb.strip_suffix(')').map(str::to_string)),
            None => (detail, None),
        };
        if kind == "tramp" {
            entry.tramp_addr = Some(addr.to_string());
            entry.tramp_sym = arrow;
        }
        if entry.callback.is_none() {
            entry.callback = callback;
        }
    }
    entry
}

fn entry_to_observed(e: EfEntry) -> Observed {
    let direct: Vec<_> = e
        .direct_targets
        .iter()
        .map(|(s, jmp)| json!({"target": s, "jmp": jmp}))
        .collect();
    Observed {
        class: HookClass::Ftrace,
        kernel_ref: KernelRef::Function(e.sym.clone()),
        attach_point: Some(e.sym.clone()),
        raw: json!({
            "sym":     e.sym,
            "module":  e.module,
            "refcnt":  e.refcnt,
            "flags":   e.flags,
            "tramp":   e.tramp_sym,
            "tramp_addr": e.tramp_addr,
            "callback": e.callback,
            "direct":  direct,
        }),
    }
}

// ── DynamicEvents ─────────────────────────────────────────────────────────

/// Reads `dynamic_events` (kernel/trace/trace_dynevent.c).
///
/// Line formats (v7.1):
/// ```text
/// p[N]:group/event sym[+off]|0xaddr [args]       kprobe
/// r[MAXACTIVE]:group/event sym+off [args]         kretprobe
/// p:group/event /file:0xoffset[(0xref)] [args]    uprobe
/// r:group/event /file:0xoffset[(0xref)] [args]    uretprobe
/// f:group/event sym[%return] [args]               fprobe
/// t:group/event sym[%return] [args]               tracepoint-based fprobe
/// ```
pub struct DynamicEvents;

impl Collector for DynamicEvents {
    fn name(&self) -> &'static str {
        "tracefs_dynamic_events"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::Other
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        let text = read_tracefs("dynamic_events")?;
        Ok(parse_dynamic_events(&text))
    }
}

pub(crate) fn parse_dynamic_events(text: &str) -> Vec<Observed> {
    let mut syms = crate::uprobe::Symbolizer::default();
    text.lines()
        .filter(|l| !l.is_empty())
        .filter_map(|l| parse_dynevent_line(l, &mut syms))
        .collect()
}

/// A uprobe target, `/file:0xoffset[(0xref)]`: the file and the offset.
fn uprobe_target(target: &str) -> Option<(&str, u64)> {
    let (path, off) = target.rsplit_once(':')?;
    let off = off.split('(').next()?.trim_start_matches("0x");
    Some((path, u64::from_str_radix(off, 16).ok()?))
}

fn parse_dynevent_line(line: &str, syms: &mut crate::uprobe::Symbolizer) -> Option<Observed> {
    // Split on the first space: "p[N]:group/event" vs rest
    let (spec, args) = line.split_once(' ').unwrap_or((line, ""));
    let args = args.trim();

    // Determine kind from first char(s)
    let (kind, spec_rest) = if let Some(r) = spec.strip_prefix('p') {
        ("kprobe", r)
    } else if let Some(r) = spec.strip_prefix('r') {
        ("kretprobe", r)
    } else if let Some(r) = spec.strip_prefix('f') {
        ("fprobe", r)
    } else if let Some(r) = spec.strip_prefix('t') {
        ("fprobe_tp", r)
    } else {
        return None;
    };

    // spec_rest = [N|MAXACTIVE]:group/event
    // Strip leading digits (maxactive / fetch count) up to the ':'
    let colon = spec_rest.find(':')?;
    let event_path = &spec_rest[colon + 1..]; // "group/event"
    let (group, event) = event_path.split_once('/')?;

    // Target is the first token of args (sym+off, mod:sym+off, 0xaddr, /file:0xoff)
    let target = args.split_whitespace().next().unwrap_or("").to_string();

    // Uprobe targets are always a path; `mod:sym` is a kprobe on a module symbol.
    let is_uprobe = target.starts_with('/');
    let is_addr = target.starts_with("0x");
    let sym_mod = target
        .split_once('+')
        .map(|(s, _)| s)
        .unwrap_or(&target)
        .trim_end_matches("%return");
    let (module, sym) = match sym_mod.split_once(':') {
        Some((m, s)) if !is_uprobe => (Some(m), s),
        _ => (None, sym_mod),
    };

    let mut extra = json!({});
    let (hook_class, kernel_ref) = if is_uprobe {
        // Keyed like the kernel's own table of uprobes, by inode and offset
        let kernel_ref = match uprobe_target(&target) {
            Some((path, off)) => {
                extra = syms.describe(path, off);
                crate::uprobe::merge(&mut extra, json!({ "path": path, "offset": off }));
                crate::uprobe::key_for_path(path, off).0
            }
            None => KernelRef::Other(format!("{group}/{event}")),
        };
        (HookClass::Uprobe, kernel_ref)
    } else if is_addr || sym.is_empty() {
        (
            HookClass::Kprobe,
            KernelRef::Other(format!("{group}/{event}")),
        )
    } else {
        // Same key as kprobes/list (`sym [mod]`), so the two views merge.
        let key = match module {
            Some(m) => format!("{sym} [{m}]"),
            None => sym.to_string(),
        };
        (HookClass::Kprobe, KernelRef::Function(key))
    };

    let mut raw = json!({
        "kind":   kind,
        "group":  group,
        "event":  event,
        "target": target,
        "module": module,
        "args":   args,
    });
    crate::uprobe::merge(&mut raw, extra);
    Some(Observed {
        class: hook_class,
        kernel_ref,
        attach_point: Some(format!("{group}/{event}")),
        raw,
    })
}

// ── KprobesList ───────────────────────────────────────────────────────────

/// Reads `kprobes/list` from debugfs (kernel/kprobes.c `show_kprobe_addr`).
///
/// This file is mode 0400 and survives lockdown=integrity (debugfs allows
/// read-only files).  It includes BPF perf_event kprobes that do not appear
/// in `dynamic_events`, making it a separate source.
///
/// Format: `addr  k|r  sym+0xoff  [mod]  [GONE][DISABLED][OPTIMIZED][FTRACE]`
pub struct KprobesList;

impl Collector for KprobesList {
    fn name(&self) -> &'static str {
        "tracefs_kprobes_list"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::Other
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        // kprobes/list lives at the debugfs root, not under tracing/.
        let path = "/sys/kernel/debug/kprobes/list";
        let text = fs::read_to_string(path).map_err(|e| match e.kind() {
            io::ErrorKind::PermissionDenied => {
                CollectError::Skipped(format!("{path}: permission denied (need root)"))
            }
            io::ErrorKind::NotFound => {
                CollectError::Skipped(format!("{path}: not found (debugfs not mounted?)"))
            }
            _ => CollectError::Failed(e),
        })?;
        Ok(parse_kprobes_list(&text))
    }
}

pub(crate) fn parse_kprobes_list(text: &str) -> Vec<Observed> {
    text.lines()
        .filter(|l| !l.is_empty())
        .filter_map(parse_kprobes_list_line)
        .collect()
}

const KPROBE_FLAGS: &[&str] = &["GONE", "DISABLED", "OPTIMIZED", "FTRACE"];

/// Split `[DISABLED][FTRACE]` into its flag names; None if the token is not flags.
fn parse_kprobe_flags(tok: &str) -> Option<Vec<String>> {
    let inner = tok.strip_prefix('[')?.strip_suffix(']')?;
    let names: Vec<String> = inner.split("][").map(str::to_string).collect();
    names
        .iter()
        .all(|n| KPROBE_FLAGS.contains(&n.as_str()))
        .then_some(names)
}

/// Parse one line of `kprobes/list`:
/// `addr  k|r  sym+0xoff  [mod]  [GONE][DISABLED][OPTIMIZED][FTRACE]`
fn parse_kprobes_list_line(line: &str) -> Option<Observed> {
    let mut parts = line.split_whitespace();
    let addr = parts.next()?; // hex address (zeroed without root)
    let probe_type = parts.next()?; // "k" or "r"
    let sym_off = parts.next()?; // "sym+0xoff" or just "sym"

    // Remaining tokens: an optional module name, then state flags printed as
    // concatenated brackets, e.g. `[DISABLED][FTRACE]` (kernel/kprobes.c report_probe).
    let mut module: Option<String> = None;
    let mut flags: Vec<String> = Vec::new();
    for tok in parts {
        if let Some(parsed) = parse_kprobe_flags(tok) {
            flags.extend(parsed);
        } else if module.is_none() {
            module = Some(tok.trim_matches(|c| c == '[' || c == ']').to_string());
        }
    }

    // Sym is the part before '+'
    let sym = sym_off.split_once('+').map(|(s, _)| s).unwrap_or(sym_off);
    let offset = sym_off
        .split_once('+')
        .and_then(|(_, off)| u64::from_str_radix(off.trim_start_matches("0x"), 16).ok());

    let is_ret = probe_type == "r";
    let gone = flags.iter().any(|f| f == "GONE");
    let disabled = flags.iter().any(|f| f == "DISABLED");
    let optimized = flags.iter().any(|f| f == "OPTIMIZED");
    let ftrace_based = flags.iter().any(|f| f == "FTRACE");

    let kernel_ref = if sym.is_empty() || addr != "0x0000000000000000" && sym == addr {
        KernelRef::Other(addr.to_string())
    } else {
        let sym_key = match &module {
            Some(m) => format!("{sym} [{m}]"),
            None => sym.to_string(),
        };
        KernelRef::Function(sym_key)
    };

    Some(Observed {
        class: HookClass::Kprobe,
        kernel_ref,
        attach_point: Some(sym.to_string()),
        raw: json!({
            "addr":       addr,
            "type":       if is_ret { "kretprobe" } else { "kprobe" },
            "sym":        sym,
            "offset":     offset,
            "module":     module,
            "gone":       gone,
            "disabled":   disabled,
            "optimized":  optimized,
            "ftrace":     ftrace_based,
        }),
    })
}

// ── tests ─────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── enabled_functions ────────────────────────────────────────────────

    // The first two entries are from Debian 6.1 and Fedora 6.19 guests: a module's
    // ftrace hook (its callback carries a module tag of its own) and a BPF LSM
    // direct call. The `ops:` form (CALL_OPS kernels, mostly arm64) is built from
    // the t_show format string.
    const EF_SAMPLE: &str = "\
do_unlinkat (1)      \ttramp: 0xffffffffc049b000 (hgn_callback+0x0/0x5 [hgn_hook]) ->hgn_callback+0x0/0x5 [hgn_hook]
bpf_lsm_file_open (1) R   D   M \ttramp: ftrace_regs_caller+0x0/0x61 (call_direct_funcs+0x0/0x20)
\tdirect(jmp)-->bpf_trampoline_6442527655+0x0/0xed
nft_do_chain [nf_tables] (1) R  \tops: kprobe_ftrace_ops+0x0/0xc0 (kprobe_ftrace_handler+0x0/0x1a0)
vfs_read (2)    
";

    #[test]
    fn ef_parses_every_entry() {
        let obs = parse_enabled_functions(EF_SAMPLE);
        assert_eq!(obs.len(), 4);
    }

    #[test]
    fn ef_callback_module_is_not_the_function_module() {
        let obs = parse_enabled_functions(EF_SAMPLE);
        let o = &obs[0];
        assert_eq!(o.kernel_ref, KernelRef::Function("do_unlinkat".into()));
        assert_eq!(o.raw["module"], serde_json::Value::Null);
        assert_eq!(o.raw["refcnt"], 1);
        assert_eq!(o.raw["flags"], "");
        assert_eq!(o.raw["tramp_addr"], "0xffffffffc049b000");
        assert_eq!(o.raw["callback"], "hgn_callback+0x0/0x5 [hgn_hook]");
        assert_eq!(o.raw["tramp"], "hgn_callback+0x0/0x5 [hgn_hook]");
    }

    #[test]
    fn ef_direct_call() {
        let obs = parse_enabled_functions(EF_SAMPLE);
        let o = &obs[1];
        assert_eq!(o.raw["flags"], "R   D   M");
        assert_eq!(o.raw["callback"], "call_direct_funcs+0x0/0x20");
        assert_eq!(o.raw["tramp"], serde_json::Value::Null);
        let direct = o.raw["direct"].as_array().unwrap();
        assert_eq!(direct.len(), 1);
        assert_eq!(direct[0]["target"], "bpf_trampoline_6442527655+0x0/0xed");
        assert_eq!(direct[0]["jmp"], true);
    }

    #[test]
    fn ef_module_function_with_ops() {
        let obs = parse_enabled_functions(EF_SAMPLE);
        assert_eq!(
            obs[2].kernel_ref,
            KernelRef::Function("nft_do_chain".into())
        );
        assert_eq!(obs[2].raw["module"], "nf_tables");
        assert_eq!(obs[2].raw["callback"], "kprobe_ftrace_handler+0x0/0x1a0");
        assert_eq!(obs[3].raw["refcnt"], 2);
    }

    #[test]
    fn ef_never_panics_on_odd_lines() {
        for line in [
            "(",
            ")",
            " (",
            "x ()",
            "x (1)\ttramp: ERROR!",
            "x [m",
            "\t",
            "x (1)\tops: (",
            "a [b] (",
        ] {
            parse_enabled_functions(line);
        }
    }

    // ── dynamic_events ───────────────────────────────────────────────────

    const DE_SAMPLE: &str = "\
p:probe/vfs_read vfs_read
r4:probe/vfs_read_ret vfs_read+0x0
f:fprobes/security_file_open security_file_open
p:uprobes/open /usr/bin/bash:0x00042000
p:hgn/nft nf_tables:nft_do_chain
p:hgn/abs 0x00000000a1b2c3d4
";

    #[test]
    fn de_module_kprobe_keys_like_kprobes_list() {
        let obs = parse_dynamic_events(DE_SAMPLE);
        assert_eq!(obs[4].class, HookClass::Kprobe);
        assert_eq!(
            obs[4].kernel_ref,
            KernelRef::Function("nft_do_chain [nf_tables]".into())
        );
        assert_eq!(obs[4].raw["module"], "nf_tables");
    }

    #[test]
    fn de_address_kprobe_keyed_by_event() {
        let obs = parse_dynamic_events(DE_SAMPLE);
        assert_eq!(obs[5].kernel_ref, KernelRef::Other("hgn/abs".into()));
    }

    #[test]
    fn de_parses_all_events() {
        let obs = parse_dynamic_events(DE_SAMPLE);
        assert_eq!(obs.len(), 6);
    }

    #[test]
    fn de_kprobe_sym_ref() {
        let obs = parse_dynamic_events(DE_SAMPLE);
        assert_eq!(obs[0].class, HookClass::Kprobe);
        assert_eq!(obs[0].kernel_ref, KernelRef::Function("vfs_read".into()));
        assert_eq!(obs[0].raw["kind"], "kprobe");
    }

    #[test]
    fn de_kretprobe() {
        let obs = parse_dynamic_events(DE_SAMPLE);
        assert_eq!(obs[1].raw["kind"], "kretprobe");
    }

    #[test]
    fn de_fprobe() {
        let obs = parse_dynamic_events(DE_SAMPLE);
        assert_eq!(obs[2].raw["kind"], "fprobe");
        assert_eq!(obs[2].class, HookClass::Kprobe);
        assert_eq!(
            obs[2].kernel_ref,
            KernelRef::Function("security_file_open".into())
        );
    }

    #[test]
    fn de_uprobe() {
        let obs = parse_dynamic_events(DE_SAMPLE);
        assert_eq!(obs[3].class, HookClass::Uprobe);
        let obs = parse_dynamic_events("p:hgn/w /nonexistent/libssl.so.3:0x0003e2a0(0x1234)\n");
        assert_eq!(obs[0].kernel_ref, KernelRef::Other("uprobe:/nonexistent/libssl.so.3+0x3e2a0".into()));
        assert_eq!(uprobe_target("/usr/bin/bash:0x00042000"), Some(("/usr/bin/bash", 0x42000)));
    }

    // ── kprobes/list ─────────────────────────────────────────────────────

    // Lines as printed by Debian 6.1 and Fedora 6.19 guests, plus module and multi-flag forms.
    const KL_SAMPLE: &str = "\
ffffffffaa9618f0  k  do_unlinkat+0x0    [FTRACE]
ffffffff8628d314  r  vfs_read+0x4    [OPTIMIZED]
ffffffffc06c0000  k  nf_hook_slow+0x0  nf_tables  [DISABLED][FTRACE]
ffffffffc06d0000  k  kmalloc+0x0    [GONE]
";

    #[test]
    fn kl_parses_four_entries() {
        let obs = parse_kprobes_list(KL_SAMPLE);
        assert_eq!(obs.len(), 4);
    }

    #[test]
    fn kl_plain_kprobe() {
        let obs = parse_kprobes_list(KL_SAMPLE);
        assert_eq!(obs[0].class, HookClass::Kprobe);
        assert_eq!(obs[0].raw["type"], "kprobe");
        assert_eq!(obs[0].raw["sym"], "do_unlinkat");
        assert_eq!(obs[0].raw["ftrace"], true);
        assert_eq!(obs[0].raw["module"], serde_json::Value::Null);
        assert_eq!(obs[0].kernel_ref, KernelRef::Function("do_unlinkat".into()));
    }

    #[test]
    fn kl_kretprobe_optimized() {
        let obs = parse_kprobes_list(KL_SAMPLE);
        assert_eq!(obs[1].raw["type"], "kretprobe");
        assert_eq!(obs[1].raw["optimized"], true);
    }

    #[test]
    fn kl_module_and_ftrace() {
        let obs = parse_kprobes_list(KL_SAMPLE);
        assert_eq!(obs[2].raw["module"], "nf_tables");
        assert_eq!(obs[2].raw["ftrace"], true);
        assert_eq!(obs[2].raw["disabled"], true);
        // sym [mod] form in kernel_ref
        assert_eq!(
            obs[2].kernel_ref,
            KernelRef::Function("nf_hook_slow [nf_tables]".into())
        );
    }

    #[test]
    fn kl_gone_flag() {
        let obs = parse_kprobes_list(KL_SAMPLE);
        assert_eq!(obs[3].raw["gone"], true);
    }

    // ── live collectors degrade gracefully ───────────────────────────────

    #[test]
    fn enabled_functions_degrades() {
        match EnabledFunctions.collect() {
            Ok(_) | Err(CollectError::Skipped(_)) => {}
            Err(CollectError::Failed(e)) => panic!("unexpected Failed: {e}"),
        }
    }

    #[test]
    fn dynamic_events_degrades() {
        match DynamicEvents.collect() {
            Ok(_) | Err(CollectError::Skipped(_)) => {}
            Err(CollectError::Failed(e)) => panic!("unexpected Failed: {e}"),
        }
    }

    #[test]
    fn kprobes_list_degrades() {
        match KprobesList.collect() {
            Ok(_) | Err(CollectError::Skipped(_)) => {}
            Err(CollectError::Failed(e)) => panic!("unexpected Failed: {e}"),
        }
    }
}
