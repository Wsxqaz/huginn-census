//! Core of the huginn kernel hook census: the data model, the collector interface and
//! the scan engine that merges observations from independent sources into hooks.

pub mod attribution;
pub mod catalog;
pub mod collector;
pub mod diff;
pub mod host;
pub mod inconsistency;
pub mod model;
pub mod report;
pub mod sarif;
pub mod scan;

pub use collector::{CollectError, Collector, Observed};
pub use model::{Flag, Hook, HookClass, KernelRef, Observation, Owner, SourceGroup, Verdict};
pub use report::{HostInfo, Report, SCHEMA_VERSION, SkippedCheck};
pub use scan::scan;
