# A BPF LSM program on file_open, attached and pinned with bpftool. On Fedora
# the BPF LSM is in lsm=, so the kernel calls it. Ubuntu builds the BPF LSM in
# but leaves it out of lsm=: the program attaches and its trampoline is patched
# in, yet security_file_open() never calls it.
cat /sys/kernel/security/lsm; echo
bpftool prog loadall bpf/lsm.bpf.o /sys/fs/bpf/hgn_lsm autoattach
bpftool link show | grep -A2 lsm
grep bpf_lsm_file_open /sys/kernel/tracing/enabled_functions
