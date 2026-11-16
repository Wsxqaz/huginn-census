# Tracepoint probes of the common kinds: a trace event enabled through tracefs,
# a perf-based BPF tracepoint program (bpftrace), and a module's own probe. The
# module also points the static call of an unused tracepoint at its own
# function, which no probe list shows. Raw tracepoints are in tracepoint-raw.
echo 1 > /sys/kernel/tracing/events/sched/sched_process_exec/enable
setsid bpftrace -e 'tracepoint:sched:sched_process_exit { }' </dev/null >/run/hgn_bpftrace.log 2>&1 &
for _ in $(seq 150); do grep -qE "Attach(ing|ed)" /run/hgn_bpftrace.log && break; sleep 0.2; done
cat /run/hgn_bpftrace.log
grep -qE "Attach(ing|ed)" /run/hgn_bpftrace.log
make -C kmod
insmod kmod/hgn_hook.ko tp=1 tpcall=1
grep hgn_hook /proc/modules
