use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::attribution;
use crate::catalog;
use crate::collector::{CollectError, Collector};
use crate::inconsistency::{self, ScanMeta};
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

    for collector in collectors {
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
                continue;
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

    // Subprogram symbols belong to their program's hook, not hooks of their own.
    inconsistency::fold_bpf_subprogs(&mut hooks);

    // ── attribution and verdict pass ────────────────────────────────────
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
    };
    for hook in hooks.values_mut() {
        attribution::attribute_hook(hook);
        catalog::apply_catalog(hook);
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
}
