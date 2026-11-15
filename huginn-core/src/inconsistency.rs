//! Cross-source consistency checks.
//!
//! After all collectors have run and observations are merged, this pass looks
//! for hooks that appear in some independent source groups but not others.
//! Such disagreements are a strong signal of evasion or tampering.
//!
//! # Rules applied
//!
//! For `BpfProg` hooks:
//! - **B seen, A not seen** — symbol in kallsyms but prog not IDR-enumerable.
//!   The IDR is the authoritative kernel list; if it's missing a prog that
//!   kallsyms shows, the IDR has been manipulated.  → `Inconsistent`.
//! - **C seen, A not seen** — a process holds an open fd for the prog, but the
//!   prog doesn't appear in the IDR walk.  Same root cause.  → `Inconsistent`.
//!
//! # Benign-disagreement exceptions
//! - **A seen, B not seen** — normal when JIT is off (`bpf_jit_enable=0`).
//!   We only check this if group B actually produced at least one result
//!   elsewhere in the same scan (proving JIT and kallsyms are working).
//!   Even then, absence in kallsyms alone doesn't set `Inconsistent`; a
//!   dedicated "A-not-in-B" flag can be added in a later milestone.
//! - **A seen, C not seen** — normal for pinned progs or progs held by the
//!   kernel itself.  The `Orphan` flag (set by attribution) covers this case.
//!
//! # NotFiring / heartbeat
//! A BPF prog with `run_cnt == 0` and `run_time_ns == 0` has never been
//! triggered since it was loaded.  This may indicate a misconfigured hook or
//! a dormant backdoor.  → `Flag::NotFiring`.  The counters only advance while
//! `kernel.bpf_stats_enabled=1`, so the flag is set only when group A saw
//! stats on (`stats_enabled` in its raw data).
//!
//! # Group E trampoline join (TODO M4)
//! `enabled_functions` tramp lines of the form `->bpf_trampoline_*` connect
//! the ftrace hook site to the BPF prog via the trampoline ID.  Cross-
//! referencing that back to a BpfLink from group A is left for a later pass.

use std::collections::HashSet;

use crate::model::{Flag, Hook, HookClass, SourceGroup, Verdict};

/// Per-scan metadata used by the inconsistency checks.
pub struct ScanMeta {
    /// Source groups where at least one collector returned `Ok` (even empty).
    /// Groups not in this set were either skipped or never attempted.
    pub ran_groups: HashSet<SourceGroup>,
    /// Source groups that produced at least one observation in this scan.
    /// A group in `ran_groups` but not here ran cleanly but found nothing
    /// (e.g. group B when JIT is off).
    pub groups_with_obs: HashSet<SourceGroup>,
}

/// Apply consistency checks to one hook.
pub fn check_hook(hook: &mut Hook, meta: &ScanMeta) {
    if matches!(hook.class, HookClass::BpfProg | HookClass::BpfLink) {
        check_bpf_visibility(hook, meta);
    }
    check_not_firing(hook);
}

fn check_bpf_visibility(hook: &mut Hook, meta: &ScanMeta) {
    let groups: HashSet<SourceGroup> = hook.observations.iter().map(|o| o.group).collect();

    let has_a = groups.contains(&SourceGroup::A);
    let has_b = groups.contains(&SourceGroup::B);
    let has_c = groups.contains(&SourceGroup::C);

    // Group B ran and produced at least one result (JIT on, kallsyms readable).
    let b_has_data = meta.groups_with_obs.contains(&SourceGroup::B);

    // B-not-A: in kallsyms but not IDR.
    if has_b && !has_a && meta.ran_groups.contains(&SourceGroup::A) {
        hook.verdict = Verdict::Inconsistent;
        return;
    }

    // C-not-A: fd held by process but not IDR-enumerable.
    if has_c && !has_a && meta.ran_groups.contains(&SourceGroup::A) {
        hook.verdict = Verdict::Inconsistent;
        return;
    }

    // A-not-B: visible in IDR but absent from kallsyms when JIT is known to be on.
    // This is suspicious but has benign causes (symbol eviction, map progs, etc.).
    // We set a weaker flag rather than Inconsistent.
    let _ = (has_a, has_b, b_has_data); // used in future milestone
}

fn check_not_firing(hook: &mut Hook) {
    if hook.class != HookClass::BpfProg {
        return;
    }
    let Some(obs) = hook.observations.iter().find(|o| o.group == SourceGroup::A) else {
        return;
    };
    if obs.raw.get("stats_enabled").and_then(|v| v.as_bool()) != Some(true) {
        return;
    }
    // Both counters must be explicitly zero (not just absent).
    let run_cnt_zero = obs.raw.get("run_cnt").and_then(|v| v.as_u64()) == Some(0);
    let run_time_zero = obs.raw.get("run_time_ns").and_then(|v| v.as_u64()) == Some(0);
    if run_cnt_zero && run_time_zero && !hook.flags.contains(&Flag::NotFiring) {
        hook.flags.push(Flag::NotFiring);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HookClass, KernelRef, Observation, Verdict};
    use serde_json::json;
    use std::collections::BTreeMap;

    fn meta(ran: &[SourceGroup], with_obs: &[SourceGroup]) -> ScanMeta {
        ScanMeta {
            ran_groups: ran.iter().copied().collect(),
            groups_with_obs: with_obs.iter().copied().collect(),
        }
    }

    fn hook_with_groups(groups: &[(SourceGroup, serde_json::Value)]) -> crate::model::Hook {
        crate::model::Hook {
            id: "h0".into(),
            class: HookClass::BpfProg,
            kernel_ref: KernelRef::BpfProgTag("deadbeef00112233".into()),
            attach_point: None,
            observations: groups
                .iter()
                .map(|(g, raw)| Observation {
                    source: "test".into(),
                    group: *g,
                    raw: raw.clone(),
                })
                .collect(),
            owner: None,
            props: BTreeMap::new(),
            verdict: Verdict::Unexplained,
            flags: vec![],
        }
    }

    #[test]
    fn b_not_a_is_inconsistent() {
        let mut h = hook_with_groups(&[(SourceGroup::B, json!({}))]);
        check_hook(
            &mut h,
            &meta(&[SourceGroup::A, SourceGroup::B], &[SourceGroup::B]),
        );
        assert_eq!(h.verdict, Verdict::Inconsistent);
    }

    #[test]
    fn c_not_a_is_inconsistent() {
        let mut h = hook_with_groups(&[(SourceGroup::C, json!({"pid": 1234}))]);
        check_hook(
            &mut h,
            &meta(&[SourceGroup::A, SourceGroup::C], &[SourceGroup::C]),
        );
        assert_eq!(h.verdict, Verdict::Inconsistent);
    }

    #[test]
    fn a_only_when_b_ran_empty_is_not_inconsistent() {
        // Group B ran but found nothing (JIT off) — A-only is benign.
        let mut h =
            hook_with_groups(&[(SourceGroup::A, json!({"run_cnt": 5, "run_time_ns": 100}))]);
        check_hook(
            &mut h,
            &meta(
                &[SourceGroup::A, SourceGroup::B],
                &[SourceGroup::A], // B ran but produced no obs
            ),
        );
        assert_eq!(h.verdict, Verdict::Unexplained); // unchanged
    }

    #[test]
    fn a_and_b_seen_is_consistent() {
        let mut h = hook_with_groups(&[
            (SourceGroup::A, json!({"run_cnt": 10, "run_time_ns": 500})),
            (SourceGroup::B, json!({})),
        ]);
        check_hook(
            &mut h,
            &meta(
                &[SourceGroup::A, SourceGroup::B],
                &[SourceGroup::A, SourceGroup::B],
            ),
        );
        assert_eq!(h.verdict, Verdict::Unexplained); // attribution sets final verdict
    }

    #[test]
    fn not_firing_flag_set_when_run_cnt_zero() {
        let mut h = hook_with_groups(&[(
            SourceGroup::A,
            json!({"run_cnt": 0, "run_time_ns": 0, "stats_enabled": true}),
        )]);
        check_hook(&mut h, &meta(&[SourceGroup::A], &[SourceGroup::A]));
        assert!(h.flags.contains(&Flag::NotFiring));
    }

    #[test]
    fn not_firing_not_set_when_stats_disabled() {
        let mut h = hook_with_groups(&[(
            SourceGroup::A,
            json!({"run_cnt": 0, "run_time_ns": 0, "stats_enabled": false}),
        )]);
        check_hook(&mut h, &meta(&[SourceGroup::A], &[SourceGroup::A]));
        assert!(!h.flags.contains(&Flag::NotFiring));
    }

    #[test]
    fn not_firing_not_set_when_run_cnt_nonzero() {
        let mut h = hook_with_groups(&[(
            SourceGroup::A,
            json!({"run_cnt": 1, "run_time_ns": 1000, "stats_enabled": true}),
        )]);
        check_hook(&mut h, &meta(&[SourceGroup::A], &[SourceGroup::A]));
        assert!(!h.flags.contains(&Flag::NotFiring));
    }

    #[test]
    fn not_firing_not_set_without_group_a() {
        // Only group B obs — no run_cnt data — should not set NotFiring.
        let mut h = hook_with_groups(&[(SourceGroup::B, json!({}))]);
        // Need A in ran_groups to avoid Inconsistent verdict check;
        // group B didn't run so we can't set A-not-B.
        // For this test just check the flag behavior.
        let mut h2 = hook_with_groups(&[(SourceGroup::A, json!({}))]);
        check_hook(&mut h2, &meta(&[SourceGroup::A], &[SourceGroup::A]));
        // run_cnt absent (not 0) → no flag
        assert!(!h2.flags.contains(&Flag::NotFiring));
        // h with B-only and A ran → Inconsistent, but still no NotFiring
        check_hook(
            &mut h,
            &meta(&[SourceGroup::A, SourceGroup::B], &[SourceGroup::B]),
        );
        assert!(!h.flags.contains(&Flag::NotFiring));
    }
}
