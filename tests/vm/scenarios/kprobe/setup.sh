# Trace kprobe and kretprobe on do_unlinkat, created through tracefs.
# Only the kprobe is enabled: a disabled trace kprobe is still registered in
# the kernel's kprobe table, so both must appear in kprobes/list.
echo 'p:hgn/unlink do_unlinkat' >> /sys/kernel/tracing/dynamic_events
echo 'r:hgn/unlink_ret do_unlinkat' >> /sys/kernel/tracing/dynamic_events
echo 1 > /sys/kernel/tracing/events/hgn/unlink/enable
cat /sys/kernel/tracing/dynamic_events
cat /sys/kernel/debug/kprobes/list
