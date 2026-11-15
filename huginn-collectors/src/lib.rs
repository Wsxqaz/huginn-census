//! Collectors that read kernel interfaces from user space. Each one implements
//! [`huginn_core::Collector`] for a single source. M1 adds the first ones.

use huginn_core::Collector;

pub mod bpf;
pub mod livepatch;
pub mod modules;

/// Every collector, in the order they run.
pub fn all() -> Vec<Box<dyn Collector>> {
    vec![
        Box::new(modules::ProcModules),
        Box::new(livepatch::SysLivepatch),
        Box::new(bpf::prog_idr::BpfProgIdr),
        Box::new(bpf::link_idr::BpfLinkIdr),
    ]
}
