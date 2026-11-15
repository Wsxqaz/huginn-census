use serde::{Deserialize, Serialize};

use crate::model::Hook;

/// Bumped on any breaking change to the JSON output.
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HostInfo {
    pub hostname: Option<String>,
    pub kernel_release: Option<String>,
    pub lockdown: Option<String>,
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
