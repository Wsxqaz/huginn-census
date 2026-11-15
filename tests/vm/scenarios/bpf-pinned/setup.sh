# Pinned program that nothing holds open and nothing ever runs.
sysctl -w kernel.bpf_stats_enabled=1
bpftool prog load bpf/sockf.bpf.o /sys/fs/bpf/hgn_pinned
