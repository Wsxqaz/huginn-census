use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::attribution;
use crate::catalog;
use crate::collector::{CollectError, Collector};
use crate::inconsistency::{self, Reread, ScanMeta};
use crate::model::{Hook, HookClass, KernelRef, Observation, SourceGroup, Verdict};
use crate::report::{HostInfo, Report, SCHEMA_VERSION, SkippedCheck};

static SCANS: AtomicU64 = AtomicU64::new(0);

/// How many scans this process has started. Collectors that share kernel
/// state read once for all of them (kallsyms, the module lists) key it by
/// this, so a long-running process doesn't judge a later scan by an earlier
/// scan's tables.
pub fn scan_number() -> u64 {
    SCANS.load(Ordering::Relaxed)
}

/// Run every collector, merge observations into hooks, attribute ownership,
/// and assign verdicts.
pub fn scan(collectors: &[Box<dyn Collector>], host: HostInfo) -> Report {
    SCANS.fetch_add(1, Ordering::Relaxed);
    let scanned_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut hooks: BTreeMap<(HookClass, KernelRef), Hook> = BTreeMap::new();
    let mut skipped = Vec::new();
    let mut ran_groups: HashSet<SourceGroup> = HashSet::new();
    let mut groups_with_obs: HashSet<SourceGroup> = HashSet::new();
    let mut ran_sources: HashSet<String> = HashSet::new();
    let mut rereads = HashMap::new();
    // Where each class's views have all been read
    let last_view: Vec<(usize, HookClass, &[&str])> = inconsistency::VIEW_SETS
        .iter()
        .filter_map(|&(class, views)| {
            let last = collectors.iter().rposition(|c| views.contains(&c.name()))?;
            Some((last, class, views))
        })
        .collect();

    for (i, collector) in collectors.iter().enumerate() {
        'collect: {
            let observed = match collector.collect_with_gaps() {
                Ok((observed, gaps)) => {
                    // Cross-source checks compare complete views only.
                    if gaps.is_empty() {
                        ran_sources.insert(collector.name().to_string());
                    }
                    skipped.extend(gaps.into_iter().map(|reason| SkippedCheck {
                        collector: collector.name().to_string(),
                        reason,
                        partial: true,
                    }));
                    observed
                }
                Err(e) => {
                    let reason = match e {
                        CollectError::Skipped(reason) => reason,
                        CollectError::Failed(err) => format!("failed: {err}"),
                    };
                    skipped.push(SkippedCheck {
                        collector: collector.name().to_string(),
                        reason,
                        partial: false,
                    });
                    break 'collect;
                }
            };

            ran_groups.insert(collector.group());
            if !observed.is_empty() {
                groups_with_obs.insert(collector.group());
            }

            for o in observed {
                let hook = hooks
                    .entry((o.class, o.kernel_ref.clone()))
                    .or_insert_with(|| Hook {
                        id: String::new(),
                        class: o.class,
                        kernel_ref: o.kernel_ref.clone(),
                        attach_point: None,
                        observations: Vec::new(),
                        owner: None,
                        props: BTreeMap::new(),
                        verdict: Verdict::Unexplained,
                        flags: Vec::new(),
                    });
                if hook.attach_point.is_none() {
                    hook.attach_point = o.attach_point;
                }
                hook.observations.push(Observation {
                    source: collector.name().to_string(),
                    group: collector.group(),
                    raw: o.raw,
                });
            }
        }
        for &(_, class, views) in last_view.iter().filter(|(last, ..)| *last == i) {
            if let Some(again) = reread(collectors, class, views, &hooks, &ran_sources) {
                rereads.insert(class, again);
            }
        }
    }

    // Subprogram symbols belong to their program's hook, not hooks of their own.
    inconsistency::fold_bpf_subprogs(&mut hooks);

    // ── attribution and verdict pass ────────────────────────────────────
    let bpf_lsm_slots = inconsistency::bpf_lsm_slots(hooks.values(), &ran_sources);
    let uprobe_multi_links = inconsistency::uprobe_multi_links(hooks.values(), &ran_sources);
    let meta = ScanMeta {
        ran_groups,
        groups_with_obs,
        ran_sources,
        ftrace_patches_all: inconsistency::ftrace_patches_all(hooks.values()),
        ftrace_sites: inconsistency::ftrace_sites(hooks.values()),
        trampolines: inconsistency::trampolines(hooks.values()),
        progs_on_progs: inconsistency::progs_on_progs(hooks.values()),
        ftrace_enabled: host.ftrace_enabled,
        kprobes_enabled: host.kprobes_enabled,
        rereads,
        active_lsms: host.active_lsms.clone(),
        bpf_lsm_slots,
        lsm_progs: inconsistency::lsm_progs(hooks.values()),
        lsm_linked: inconsistency::lsm_linked(hooks.values()),
        uprobe_multi_links,
    };
    for hook in hooks.values_mut() {
        attribution::attribute_hook(hook);
    }
    // The kernel's own programs are known only when each is the only one
    let kernel_progs = catalog::kernel_prog_counts(hooks.values());
    for hook in hooks.values_mut() {
        catalog::apply_catalog(hook, &kernel_progs);
        // Inconsistency check runs last: it may override verdict to Inconsistent.
        inconsistency::check_hook(hook, &meta);
    }

    // Ids are positional within one report; `diff` will match on kernel_ref instead.
    let hooks = hooks
        .into_values()
        .enumerate()
        .map(|(i, mut h)| {
            h.id = format!("h{i}");
            h
        })
        .collect();

    Report {
        schema_version: SCHEMA_VERSION,
        huginn_version: env!("CARGO_PKG_VERSION").to_string(),
        scanned_at,
        host,
        hooks,
        skipped,
    }
}

/// Read `class`'s views again if some object is in some of them and not
/// others. They are read one after another (the module files, then the
/// kernel-memory walks), and a module that loads or unloads in between is
/// in some and not others. This runs as soon as the last of them has, so a
/// module hidden only for a moment is still hidden the second time. Within
/// a scan the memory walks come from one snapshot, so it is the files'
/// second read, taken after it, that settles a load or unload. None if
/// nothing disagrees, or a view that read completely the first time
/// doesn't the second.
fn reread(
    collectors: &[Box<dyn Collector>],
    class: HookClass,
    views: &[&str],
    hooks: &BTreeMap<(HookClass, KernelRef), Hook>,
    ran_sources: &HashSet<String>,
) -> Option<Reread> {
    if !hooks
        .values()
        .any(|h| h.class == class && inconsistency::views_disagree(h, views, ran_sources).is_some())
    {
        return None;
    }
    let mut again = Reread::default();
    for c in collectors.iter().filter(|c| views.contains(&c.name())) {
        let Ok((observed, gaps)) = c.collect_with_gaps() else {
            continue;
        };
        if gaps.is_empty() {
            again.ran.insert(c.name().to_string());
        }
        for o in observed.into_iter().filter(|o| o.class == class) {
            again
                .seen
                .entry(o.kernel_ref)
                .or_default()
                .insert(c.name().to_string());
        }
    }
    views
        .iter()
        .all(|v| !ran_sources.contains(*v) || again.ran.contains(*v))
        .then_some(again)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::Observed;
    use crate::model::SourceGroup;

    struct Fixed {
        name: &'static str,
        group: SourceGroup,
        result: fn() -> Result<Vec<Observed>, CollectError>,
    }

    impl Collector for Fixed {
        fn name(&self) -> &'static str {
            self.name
        }
        fn group(&self) -> SourceGroup {
            self.group
        }
        fn collect(&self) -> Result<Vec<Observed>, CollectError> {
            (self.result)()
        }
    }

    fn prog(tag: &str) -> Observed {
        Observed {
            class: HookClass::BpfProg,
            kernel_ref: KernelRef::BpfProgTag(tag.to_string()),
            attach_point: None,
            raw: serde_json::json!({ "tag": tag }),
        }
    }

    #[test]
    fn empty_scan_is_valid_json() {
        let report = scan(&[], HostInfo::default());
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["schema_version"], SCHEMA_VERSION);
        assert_eq!(json["hooks"], serde_json::json!([]));
        assert_eq!(json["skipped"], serde_json::json!([]));
    }

    #[test]
    fn same_object_from_two_groups_merges_into_one_hook() {
        let collectors: Vec<Box<dyn Collector>> = vec![
            Box::new(Fixed {
                name: "id_walk",
                group: SourceGroup::A,
                result: || Ok(vec![prog("aa"), prog("bb")]),
            }),
            Box::new(Fixed {
                name: "kallsyms",
                group: SourceGroup::B,
                result: || Ok(vec![prog("aa")]),
            }),
        ];
        let report = scan(&collectors, HostInfo::default());

        assert_eq!(report.hooks.len(), 2);
        let aa = report
            .hooks
            .iter()
            .find(|h| h.kernel_ref == KernelRef::BpfProgTag("aa".into()))
            .unwrap();
        assert_eq!(aa.groups(), vec![SourceGroup::A, SourceGroup::B]);
        let bb = report
            .hooks
            .iter()
            .find(|h| h.kernel_ref == KernelRef::BpfProgTag("bb".into()))
            .unwrap();
        assert_eq!(bb.groups(), vec![SourceGroup::A]);
    }

    fn sym(tag: &str, name: &str, addr: &str) -> Observed {
        Observed {
            raw: serde_json::json!({ "prog_name": name, "addr": addr }),
            ..prog(tag)
        }
    }

    #[test]
    fn subprog_symbol_joins_its_program() {
        let collectors: Vec<Box<dyn Collector>> = vec![
            Box::new(Fixed {
                name: "bpf_prog_idr",
                group: SourceGroup::A,
                result: || {
                    Ok(vec![Observed {
                        raw: serde_json::json!({
                            "name": "main",
                            "jited_ksyms": ["0xffffffffc0001000", "0xffffffffc0002000"],
                        }),
                        ..prog("aa")
                    }])
                },
            }),
            Box::new(Fixed {
                name: "bpf_kallsyms",
                group: SourceGroup::B,
                result: || {
                    Ok(vec![
                        sym("aa", "main", "0xffffffffc0001000"),
                        sym("bb", "memset", "0xffffffffc0002000"),
                        sym("cc", "hidden", "0xffffffffc0003000"),
                    ])
                },
            }),
        ];
        let report = scan(&collectors, HostInfo::default());

        let refs: Vec<_> = report.hooks.iter().map(|h| &h.kernel_ref).collect();
        assert_eq!(
            refs,
            vec![
                &KernelRef::BpfProgTag("aa".into()),
                &KernelRef::BpfProgTag("cc".into())
            ]
        );
        assert_ne!(report.hooks[0].verdict, Verdict::Inconsistent);
        assert_eq!(report.hooks[0].observations.len(), 3);
        assert_eq!(report.hooks[0].observations[2].raw["subprog"], true);
        assert_eq!(report.hooks[1].verdict, Verdict::Inconsistent);
    }

    #[test]
    fn failing_collector_is_reported_as_skipped() {
        let collectors: Vec<Box<dyn Collector>> = vec![Box::new(Fixed {
            name: "tracefs",
            group: SourceGroup::E,
            result: || Err(CollectError::Skipped("tracefs not mounted".into())),
        })];
        let report = scan(&collectors, HostInfo::default());

        assert!(report.hooks.is_empty());
        assert_eq!(
            report.skipped,
            vec![SkippedCheck {
                collector: "tracefs".into(),
                reason: "tracefs not mounted".into(),
                partial: false,
            }]
        );
    }
    /// A module view whose reads return `reads[0]`, `reads[1]`, ... (the
    /// last one from then on); `None` fails the read.
    struct Reads {
        name: &'static str,
        reads: Vec<Option<Vec<&'static str>>>,
        calls: AtomicU64,
    }

    fn reads(name: &'static str, reads: Vec<Option<Vec<&'static str>>>) -> Box<dyn Collector> {
        Box::new(Reads {
            name,
            reads,
            calls: AtomicU64::new(0),
        })
    }

    impl Collector for Reads {
        fn name(&self) -> &'static str {
            self.name
        }
        fn group(&self) -> SourceGroup {
            SourceGroup::Other
        }
        fn collect(&self) -> Result<Vec<Observed>, CollectError> {
            let n = self.calls.fetch_add(1, Ordering::Relaxed) as usize;
            let read = &self.reads[n.min(self.reads.len() - 1)];
            let Some(names) = read else {
                return Err(CollectError::Skipped("gone".into()));
            };
            Ok(names
                .iter()
                .map(|m| Observed {
                    class: HookClass::KernelModule,
                    kernel_ref: KernelRef::Module(m.to_string()),
                    attach_point: None,
                    raw: serde_json::json!({}),
                })
                .collect())
        }
    }

    fn module_verdict(collectors: &[Box<dyn Collector>], name: &str) -> Option<Verdict> {
        scan(collectors, HostInfo::default())
            .hooks
            .into_iter()
            .find(|h| h.kernel_ref == KernelRef::Module(name.into()))
            .map(|h| h.verdict)
    }

    #[test]
    fn module_loaded_mid_scan_is_not_hidden() {
        // nf_tables loads after the module files are read, before the walks
        let collectors = vec![
            reads("proc_modules", vec![Some(vec![]), Some(vec!["nf_tables"])]),
            reads("sys_module", vec![Some(vec![]), Some(vec!["nf_tables"])]),
            reads("kmem_module_list", vec![Some(vec!["nf_tables"])]),
            reads("kmem_mod_tree", vec![Some(vec!["nf_tables"])]),
        ];
        assert_ne!(
            module_verdict(&collectors, "nf_tables"),
            Some(Verdict::Inconsistent)
        );
    }

    #[test]
    fn module_unloaded_mid_scan_is_not_hidden() {
        let collectors = vec![
            reads("proc_modules", vec![Some(vec!["foo"]), Some(vec![])]),
            reads("sys_module", vec![Some(vec!["foo"]), Some(vec![])]),
            reads("kmem_module_list", vec![Some(vec![])]),
            reads("kmem_mod_tree", vec![Some(vec![])]),
        ];
        assert_ne!(
            module_verdict(&collectors, "foo"),
            Some(Verdict::Inconsistent)
        );
    }

    #[test]
    fn module_hidden_in_both_reads_is_inconsistent() {
        let collectors = vec![
            reads("proc_modules", vec![Some(vec![])]),
            reads("sys_module", vec![Some(vec!["rk"])]),
            reads("kmem_module_list", vec![Some(vec![])]),
            reads("kmem_mod_tree", vec![Some(vec!["rk"])]),
        ];
        assert_eq!(
            module_verdict(&collectors, "rk"),
            Some(Verdict::Inconsistent)
        );
    }

    #[test]
    fn failed_second_read_keeps_the_first_verdict() {
        let collectors = vec![
            reads("proc_modules", vec![Some(vec![]), None]),
            reads("kmem_mod_tree", vec![Some(vec!["rk"])]),
        ];
        assert_eq!(
            module_verdict(&collectors, "rk"),
            Some(Verdict::Inconsistent)
        );
    }

    #[test]
    fn agreeing_views_are_read_once() {
        let collectors = vec![
            reads("proc_modules", vec![Some(vec!["a"])]),
            reads("kmem_mod_tree", vec![Some(vec!["a"])]),
        ];
        let report = scan(&collectors, HostInfo::default());
        assert_eq!(report.hooks[0].verdict, Verdict::Unexplained);
        let hook = report.hooks.into_iter().next().unwrap();
        let hooks = BTreeMap::from([((hook.class, hook.kernel_ref.clone()), hook)]);
        let ran = ["proc_modules", "kmem_mod_tree"].map(String::from).into();
        let views = &["proc_modules", "kmem_mod_tree"];
        assert!(reread(&collectors, HookClass::KernelModule, views, &hooks, &ran).is_none());
    }

    static UNHIDDEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    /// `/proc/modules` lists `rk` once a later collector has run.
    struct HiddenUntilLater;

    impl Collector for HiddenUntilLater {
        fn name(&self) -> &'static str {
            "proc_modules"
        }
        fn group(&self) -> SourceGroup {
            SourceGroup::Other
        }
        fn collect(&self) -> Result<Vec<Observed>, CollectError> {
            let names = if UNHIDDEN.load(Ordering::Relaxed) {
                vec!["rk"]
            } else {
                vec![]
            };
            reads("proc_modules", vec![Some(names)]).collect()
        }
    }

    struct Later;

    impl Collector for Later {
        fn name(&self) -> &'static str {
            "later"
        }
        fn group(&self) -> SourceGroup {
            SourceGroup::Other
        }
        fn collect(&self) -> Result<Vec<Observed>, CollectError> {
            UNHIDDEN.store(true, Ordering::Relaxed);
            Ok(vec![])
        }
    }

    #[test]
    fn module_hidden_for_a_moment_is_inconsistent() {
        // Read again straight after its views, not after the rest of the scan
        let collectors: Vec<Box<dyn Collector>> = vec![
            Box::new(HiddenUntilLater),
            reads("sys_module", vec![Some(vec!["rk"])]),
            Box::new(Later),
        ];
        assert_eq!(
            module_verdict(&collectors, "rk"),
            Some(Verdict::Inconsistent)
        );
    }
}
