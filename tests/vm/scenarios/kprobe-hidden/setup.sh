# A kprobe hidden from kprobes/list while it stays in kprobe_table. The module
# registers a kprobe and kretprobe on vfs_rmdir, then an IPMODIFY ftrace op on
# show_kprobe_addr suppresses that bucket's row. A trace kprobe on the same
# function is added through tracefs, so dynamic_events also disagrees with the
# list. kprobe_table (memory) and dynamic_events both show vfs_rmdir; the list
# does not.
make -C kmod
insmod kmod/hgn_hook.ko hidekp=1
echo 'p:hgnr vfs_rmdir' >> /sys/kernel/tracing/kprobe_events
echo 1 > /sys/kernel/tracing/events/kprobes/hgnr/enable
grep hgn_hook /proc/modules
# vfs_rmdir is gone from the list but still named in dynamic_events.
! grep -q vfs_rmdir /sys/kernel/debug/kprobes/list
grep -q vfs_rmdir /sys/kernel/tracing/dynamic_events
