use serde::{Deserialize, Serialize};

use crate::model::Hook;

/// Bumped on any breaking change to the JSON output.
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HostInfo {
    pub hostname: Option<String>,
    pub kernel_release: Option<String>,
    pub lockdown: Option<String>,
    /// `kernel.ftrace_enabled`. Off, ftrace unpatches every function: BPF
    /// trampolines (fentry, fexit, LSM) and ftrace-based kprobes stop running,
    /// while their links and probes stay registered. `None` if unreadable.
    pub ftrace_enabled: Option<bool>,
    /// debugfs `kprobes/enabled`. Off, every kprobe is disarmed, though
    /// `kprobes/list` still lists it. `None` if unreadable.
    pub kprobes_enabled: Option<bool>,
    /// The active LSMs, in call order, from `/sys/kernel/security/lsm`. A
    /// kernel can have the BPF LSM built in without `bpf` on this list; its
    /// programs then attach but are never called. `None` if unreadable.
    #[serde(default)]
    pub active_lsms: Option<Vec<String>>,
}

impl HostInfo {
    /// Kernel switches that are off and leave registered hooks unpatched. A
    /// scan taken while any is off is blinded, not clean: the hooks it lists
    /// as present may not run.
    pub fn hooks_switched_off(&self) -> Vec<&'static str> {
        let mut off = Vec::new();
        if self.ftrace_enabled == Some(false) {
            off.push("kernel.ftrace_enabled=0");
        }
        if self.kprobes_enabled == Some(false) {
            off.push("kprobes/enabled=0");
        }
        off
    }

    /// Whether `bpf` is among the active LSMs; `None` if the list couldn't be read.
    pub fn bpf_lsm_active(&self) -> Option<bool> {
        self.active_lsms
            .as_ref()
            .map(|l| l.iter().any(|m| m == "bpf"))
    }
}

impl Report {
    /// Warnings about the whole host, beyond the hooks: kill switches that are
    /// off, and BPF LSM programs attached while the BPF LSM isn't active.
    pub fn host_warnings(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .host
            .hooks_switched_off()
            .into_iter()
            .map(|s| format!("{s}: registered hooks are not patched in and do not run"))
            .collect();
        if self.host.bpf_lsm_active() == Some(false) {
            let n = self
                .hooks
                .iter()
                .filter(|h| h.class == crate::model::HookClass::BpfLink)
                .filter(|h| {
                    h.flags
                        .iter()
                        .any(|f| matches!(f, crate::model::Flag::Unreachable(_)))
                })
                .count();
            if n > 0 {
                let lsms = self.host.active_lsms.as_deref().unwrap_or_default().join(",");
                out.push(format!(
                    "the BPF LSM is not active (lsm={lsms}): {n} BPF LSM link(s) are attached but the kernel never calls them"
                ));
            }
        }
        out
    }
}

/// A check that did not run, and why. Listed so absence is never mistaken for "clean".
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SkippedCheck {
    pub collector: String,
    pub reason: String,
    /// The collector ran and its results are in the report, but this part of its
    /// source could not be read.
    #[serde(default)]
    pub partial: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub schema_version: u32,
    pub huginn_version: String,
    /// Unix seconds when the scan started.
    pub scanned_at: u64,
    pub host: HostInfo,
    pub hooks: Vec<Hook>,
    pub skipped: Vec<SkippedCheck>,
}
