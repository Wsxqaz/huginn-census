# A BPF kprobe through a perf event (bpftrace): kprobes/list shows the probe
# with no owner; BPF_TASK_FD_QUERY on bpftrace's perf event fd names it.
setsid bpftrace -e 'kprobe:do_unlinkat { }' </dev/null >/run/hgn_bpftrace.log 2>&1 &
for _ in $(seq 150); do grep -qE "Attach(ing|ed)" /run/hgn_bpftrace.log && break; sleep 0.2; done
cat /run/hgn_bpftrace.log
grep -qE "Attach(ing|ed)" /run/hgn_bpftrace.log
grep do_unlinkat /sys/kernel/debug/kprobes/list
