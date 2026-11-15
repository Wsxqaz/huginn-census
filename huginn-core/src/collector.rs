use crate::model::{HookClass, KernelRef, SourceGroup};

/// One kernel object as reported by a single collector.
#[derive(Debug, Clone, PartialEq)]
pub struct Observed {
    pub class: HookClass,
    pub kernel_ref: KernelRef,
    pub attach_point: Option<String>,
    pub raw: serde_json::Value,
}

#[derive(Debug, thiserror::Error)]
pub enum CollectError {
    /// The check could not run on this host (missing file, lockdown, config off).
    /// Reported in the output, never treated as "clean".
    #[error("skipped: {0}")]
    Skipped(String),
    #[error(transparent)]
    Failed(#[from] std::io::Error),
}

/// A single source of hook observations. Each implementation reads one kernel
/// interface and belongs to exactly one [`SourceGroup`].
pub trait Collector {
    /// Stable identifier used in output, e.g. `bpf_id_walk`.
    fn name(&self) -> &'static str;
    fn group(&self) -> SourceGroup;
    fn collect(&self) -> Result<Vec<Observed>, CollectError>;

    /// Like [`Collector::collect`], plus the parts of the source that could not be read.
    /// Override when a collector can fail partway and still return useful results;
    /// each gap is reported so a partial read is never mistaken for a complete one.
    fn collect_with_gaps(&self) -> Result<(Vec<Observed>, Vec<String>), CollectError> {
        self.collect().map(|observed| (observed, Vec::new()))
    }
}
