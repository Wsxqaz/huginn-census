# Pinned program with a BPF-to-BPF subprogram. The subprogram's kallsyms symbol
# has its own tag, which the prog IDR never lists.
bpftool prog load bpf/subprog.bpf.o /sys/fs/bpf/hgn_subprog
grep -q "bpf_prog_.*_hgn_subprog_helper" /proc/kallsyms
