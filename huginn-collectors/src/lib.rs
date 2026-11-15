//! Collectors that read kernel interfaces from user space. Each one implements
//! [`huginn_core::Collector`] for a single source. M1 adds the first ones.

use huginn_core::Collector;

/// Every collector, in the order they run.
pub fn all() -> Vec<Box<dyn Collector>> {
    Vec::new()
}
