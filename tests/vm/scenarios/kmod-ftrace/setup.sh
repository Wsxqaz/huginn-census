# Out-of-tree module with an ftrace hook on do_unlinkat, a kprobe and kretprobe
# on vfs_rmdir, netfilter hooks on ipv4 local_in and lo's ingress, a probe on the
# sched_process_fork tracepoint, and keyboard and module notifiers, left visible.
# nfnetlink_hook gives netfilter its second view where the kernel has it
# (Fedora); Debian's kernel doesn't build it.
modprobe nfnetlink_hook 2>/dev/null || true
make -C kmod
insmod kmod/hgn_hook.ko nf=1 nfdev=1 kp=1 tp=1 nb=1
grep hgn_hook /proc/modules
cat /sys/kernel/tracing/enabled_functions
grep -E "hgn|ftrace_trampoline" /proc/kallsyms
