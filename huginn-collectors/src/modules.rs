//! Loaded kernel modules from /proc/modules (kernel/module/procfs.c `m_show`).

use std::fs;

use huginn_core::{CollectError, Collector, HookClass, KernelRef, Observed, SourceGroup};
use serde_json::json;

pub struct ProcModules;

impl Collector for ProcModules {
    fn name(&self) -> &'static str {
        "proc_modules"
    }
    fn group(&self) -> SourceGroup {
        SourceGroup::Other
    }
    fn collect(&self) -> Result<Vec<Observed>, CollectError> {
        let text = fs::read_to_string("/proc/modules")?;
        Ok(text.lines().filter_map(parse_line).collect())
    }
}

/// `name size refcnt deps state addr [(taints)]`, e.g.
/// `nf_tables 389120 4 nft_compat,nft_ct, Live 0xffffffffc0a00000 (OE)`.
fn parse_line(line: &str) -> Option<Observed> {
    let mut f = line.split_whitespace();
    let name = f.next()?;
    let size: u64 = f.next()?.parse().ok()?;
    let refcnt = f.next()?;
    let deps = f.next()?;
    let state = f.next()?;
    let addr = f.next()?;
    // module_flags(..., show_state=true) wraps taints in parens and may append
    // '+' (loading) or '-' (unloading) after them.
    let taints: String = f
        .next()
        .map(|t| {
            t.trim_matches(|c| c == '(' || c == ')' || c == '+' || c == '-')
                .to_string()
        })
        .unwrap_or_default();

    // print_unload_info: users each followed by ',', "[permanent]," if the module has
    // init but no exit, or "-" if neither.
    let mut permanent = false;
    let deps: Vec<&str> = deps
        .split(',')
        .filter(|d| match *d {
            "" | "-" => false,
            "[permanent]" => {
                permanent = true;
                false
            }
            _ => true,
        })
        .collect();

    Some(Observed {
        class: HookClass::KernelModule,
        kernel_ref: KernelRef::Module(name.to_string()),
        attach_point: None,
        raw: json!({
            "size": size,
            "refcnt": refcnt.parse::<i64>().ok(),
            "used_by": deps,
            "permanent": permanent,
            "state": state,
            "text_addr": addr,
            "taints": taints,
            "out_of_tree": taints.contains('O'),
            "unsigned": taints.contains('E'),
            "proprietary": taints.contains('P'),
            "livepatch": taints.contains('K'),
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tainted_module_with_users() {
        let o = parse_line("eptile 16384 0 - Live 0x0000000000000000 (OE)").unwrap();
        assert_eq!(o.kernel_ref, KernelRef::Module("eptile".into()));
        assert_eq!(o.raw["taints"], "OE");
        assert_eq!(o.raw["out_of_tree"], true);
        assert_eq!(o.raw["unsigned"], true);
        assert_eq!(o.raw["used_by"], json!([]));
    }

    #[test]
    fn clean_module_lists_users() {
        let o =
            parse_line("nf_tables 389120 4 nft_compat,nft_ct, Live 0xffffffffc0a00000").unwrap();
        assert_eq!(o.raw["used_by"], json!(["nft_compat", "nft_ct"]));
        assert_eq!(o.raw["taints"], "");
        assert_eq!(o.raw["refcnt"], 4);
    }

    #[test]
    fn permanent_marker_is_not_a_user() {
        let o = parse_line("foo 8192 1 bar,[permanent], Live 0x0000000000000000").unwrap();
        assert_eq!(o.raw["used_by"], json!(["bar"]));
        assert_eq!(o.raw["permanent"], true);
    }

    #[test]
    fn out_of_tree_signed_module() {
        // Real line from the dev host (NVIDIA akmod): out-of-tree but not unsigned.
        let o = parse_line(
            "nvidia 17956864 603 nvidia_uvm,nvidia_modeset, Live 0x0000000000000000 (O)",
        )
        .unwrap();
        assert_eq!(o.raw["out_of_tree"], true);
        assert_eq!(o.raw["unsigned"], false);
    }

    #[test]
    fn unloading_marker_is_stripped() {
        let o = parse_line("foo 8192 0 - Unloading 0x0000000000000000 (O-)").unwrap();
        assert_eq!(o.raw["taints"], "O");
        assert_eq!(o.raw["state"], "Unloading");
    }

    #[test]
    fn reads_this_hosts_modules() {
        // /proc/modules is world-readable (addresses are zeroed without root).
        let n = ProcModules.collect().unwrap().len();
        assert!(n > 0, "expected loaded modules on a test host");
    }
}
