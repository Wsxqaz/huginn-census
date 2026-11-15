//! Diff two huginn reports to find new, removed, and changed hooks.
//!
//! Hooks are matched across reports by `(class, kernel_ref)`.  The positional
//! `id` field is not stable across scans.
//!
//! Typical use:
//! ```text
//! huginn scan --json > baseline.json
//! # ... time passes ...
//! huginn diff baseline.json
//! ```

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::model::{Flag, Hook, HookClass, KernelRef, Verdict};
use crate::report::Report;

/// The result of comparing a baseline report to a current report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Diff {
    /// Hooks present in the current scan but absent in the baseline.
    pub new_hooks: Vec<Hook>,
    /// Hooks present in the baseline but absent in the current scan.
    pub removed_hooks: Vec<Hook>,
    /// Hooks present in both scans whose verdict or flags changed.
    pub changed: Vec<Change>,
}

impl Diff {
    pub fn is_clean(&self) -> bool {
        self.new_hooks.is_empty() && self.removed_hooks.is_empty() && self.changed.is_empty()
    }
}

/// A hook whose verdict or flags changed between scans.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Change {
    pub class: HookClass,
    pub kernel_ref: KernelRef,
    pub old_verdict: Verdict,
    pub new_verdict: Verdict,
    pub old_flags: Vec<Flag>,
    pub new_flags: Vec<Flag>,
}

/// Compute the diff between a `baseline` and a `current` report.
pub fn compute(baseline: &Report, current: &Report) -> Diff {
    type Key<'a> = (&'a HookClass, &'a KernelRef);

    let baseline_map: HashMap<Key, &Hook> = baseline
        .hooks
        .iter()
        .map(|h| ((&h.class, &h.kernel_ref), h))
        .collect();
    let current_map: HashMap<Key, &Hook> = current
        .hooks
        .iter()
        .map(|h| ((&h.class, &h.kernel_ref), h))
        .collect();

    let new_hooks = current
        .hooks
        .iter()
        .filter(|h| !baseline_map.contains_key(&(&h.class, &h.kernel_ref)))
        .cloned()
        .collect();

    let removed_hooks = baseline
        .hooks
        .iter()
        .filter(|h| !current_map.contains_key(&(&h.class, &h.kernel_ref)))
        .cloned()
        .collect();

    let changed = current
        .hooks
        .iter()
        .filter_map(|h| {
            let old = baseline_map.get(&(&h.class, &h.kernel_ref))?;
            if old.verdict == h.verdict && old.flags == h.flags {
                return None;
            }
            Some(Change {
                class: h.class,
                kernel_ref: h.kernel_ref.clone(),
                old_verdict: old.verdict,
                new_verdict: h.verdict,
                old_flags: old.flags.clone(),
                new_flags: h.flags.clone(),
            })
        })
        .collect();

    Diff {
        new_hooks,
        removed_hooks,
        changed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HookClass, KernelRef, Verdict};
    use crate::report::Report;
    use std::collections::BTreeMap;

    fn empty_report() -> Report {
        Report {
            schema_version: 1,
            huginn_version: "0.0.1".into(),
            scanned_at: 0,
            host: Default::default(),
            hooks: vec![],
            skipped: vec![],
        }
    }

    fn hook(tag: &str, verdict: Verdict) -> Hook {
        Hook {
            id: "h0".into(),
            class: HookClass::BpfProg,
            kernel_ref: KernelRef::BpfProgTag(tag.into()),
            attach_point: None,
            observations: vec![],
            owner: None,
            props: BTreeMap::new(),
            verdict,
            flags: vec![],
        }
    }

    #[test]
    fn identical_reports_are_clean() {
        let r = Report {
            hooks: vec![hook("aabb", Verdict::Known)],
            ..empty_report()
        };
        let d = compute(&r, &r);
        assert!(d.is_clean());
    }

    #[test]
    fn new_hook_detected() {
        let baseline = empty_report();
        let current = Report {
            hooks: vec![hook("aabb", Verdict::Unexplained)],
            ..empty_report()
        };
        let d = compute(&baseline, &current);
        assert_eq!(d.new_hooks.len(), 1);
        assert!(d.removed_hooks.is_empty());
    }

    #[test]
    fn removed_hook_detected() {
        let baseline = Report {
            hooks: vec![hook("aabb", Verdict::Known)],
            ..empty_report()
        };
        let current = empty_report();
        let d = compute(&baseline, &current);
        assert!(d.new_hooks.is_empty());
        assert_eq!(d.removed_hooks.len(), 1);
    }

    #[test]
    fn changed_verdict_detected() {
        let baseline = Report {
            hooks: vec![hook("aabb", Verdict::Unexplained)],
            ..empty_report()
        };
        let current = Report {
            hooks: vec![hook("aabb", Verdict::Known)],
            ..empty_report()
        };
        let d = compute(&baseline, &current);
        assert!(d.new_hooks.is_empty());
        assert!(d.removed_hooks.is_empty());
        assert_eq!(d.changed.len(), 1);
        assert_eq!(d.changed[0].old_verdict, Verdict::Unexplained);
        assert_eq!(d.changed[0].new_verdict, Verdict::Known);
    }
}
