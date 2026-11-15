# Trace kprobe on do_unlinkat, created and enabled through tracefs.
echo 'p:hgn/unlink do_unlinkat' >> /sys/kernel/tracing/dynamic_events
echo 1 > /sys/kernel/tracing/events/hgn/unlink/enable
cat /sys/kernel/debug/kprobes/list
