# An ftrace hook unlinked from ftrace_ops_list while its call site stays patched.
# The module hooks do_unlinkat through ftrace, then splices its ftrace_ops out of
# ftrace_ops_list without going through the ftrace update path. enabled_functions
# still lists do_unlinkat as patched; the ops-list walk no longer finds an ops
# that covers it.
make -C kmod
insmod kmod/hgn_hook.ko hideft=1
grep hgn_hook /proc/modules
grep -qw do_unlinkat /sys/kernel/tracing/enabled_functions
