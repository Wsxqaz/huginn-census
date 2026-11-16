# BPF raw tracepoint attached by bpftrace. Debian 12's bpftrace (0.17) has no
# raw tracepoint probes, so this runs on Fedora only.
setsid bpftrace -e 'rawtracepoint:sched_process_free { }' </dev/null >/run/hgn_bpftrace.log 2>&1 &
for _ in $(seq 150); do grep -qE "Attach(ing|ed)" /run/hgn_bpftrace.log && break; sleep 0.2; done
cat /run/hgn_bpftrace.log
grep -qE "Attach(ing|ed)" /run/hgn_bpftrace.log
