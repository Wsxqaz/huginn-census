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
