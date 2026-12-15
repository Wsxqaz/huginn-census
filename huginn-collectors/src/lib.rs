//! Collectors that read kernel interfaces from user space. Each one implements
//! [`huginn_core::Collector`] for a single source. M1 adds the first ones.

use huginn_core::Collector;

pub mod bpf;
pub mod elf;
pub mod fanotify;
pub mod kmem;
pub mod livepatch;
pub mod modules;
pub mod nfnetlink;
pub mod proc_bpf_fdinfo;
pub mod tracefs;
pub mod uprobe;

/// Every collector, in the order they run.
pub fn all() -> Vec<Box<dyn Collector>> {
    vec![
        Box::new(modules::ProcModules),
        Box::new(modules::SysModule),
        Box::new(kmem::modules::KmemModuleList),
        Box::new(kmem::modules::KmemModTree),
        Box::new(livepatch::SysLivepatch),
        Box::new(kmem::livepatch::KmemLivepatch),
        Box::new(bpf::prog_idr::BpfProgIdr),
        Box::new(bpf::kallsyms::BpfKallsyms),
        Box::new(bpf::link_idr::BpfLinkIdr),
        Box::new(proc_bpf_fdinfo::ProcBpfFdinfo),
        Box::new(bpf::perf_events::ProcPerfEvents),
        Box::new(bpf::cgroup_attach::BpfCgroupAttach),
        Box::new(bpf::pins::BpffsPins),
        Box::new(bpf::map_holders::ProcBpfMapHolders),
        Box::new(kmem::sockets::KmemSocketFilters),
        Box::new(fanotify::ProcFanotify),
        Box::new(nfnetlink::NfnetlinkHooks),
        Box::new(kmem::netfilter::KmemNfHooks),
        Box::new(tracefs::EnabledFunctions),
        Box::new(kmem::ftrace::KmemFtraceOps),
        Box::new(tracefs::DynamicEvents),
        Box::new(tracefs::KprobesList),
        Box::new(kmem::kprobes::KmemKprobes),
        Box::new(kmem::uprobes::KmemUprobes),
        Box::new(kmem::tracepoints::KmemTracepoints),
        Box::new(kmem::lsm::KmemLsm),
        Box::new(kmem::notifiers::KmemNotifiers),
        Box::new(kmem::text_entry::KmemTextEntries),
    ]
}
