# Out-of-tree module with an ftrace hook on do_unlinkat, left visible.
make -C kmod
insmod kmod/hgn_hook.ko
grep hgn_hook /proc/modules
cat /sys/kernel/tracing/enabled_functions
grep -E "hgn|ftrace_trampoline" /proc/kallsyms
