# fentry on do_unlinkat via bpftrace (Debian 12's bpftool cannot attach tracing programs).
setsid bpftrace -e 'kfunc:do_unlinkat { }' </dev/null >/run/hgn_bpftrace.log 2>&1 &
for _ in $(seq 150); do grep -q '^do_unlinkat' /sys/kernel/tracing/enabled_functions && break; sleep 0.2; done
grep '^do_unlinkat' -A3 /sys/kernel/tracing/enabled_functions
touch /tmp/hgn_x && rm /tmp/hgn_x
