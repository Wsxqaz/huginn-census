# Issue #9: hooks dressed up as catalogued products' must not be Known.
#
# 1. A socket filter named systemd_fake, held by a copy of python3 at /tmp/tc.
#    Before: Known as systemd (name contains "systemd") or iproute2 (path
#    contains "/tc").
cp "$(readlink -f "$(command -v python3)")" /tmp/tc
bpftool prog load bpf/impostor.bpf.o /sys/fs/bpf/hgn_impostor
setsid /tmp/tc bin/hold.py /sys/fs/bpf/hgn_impostor /run/hgn_hold.pid </dev/null >/run/hgn_hold.log 2>&1 &
for _ in $(seq 100); do [ -s /run/hgn_hold.pid ] && break; sleep 0.1; done
test -s /run/hgn_hold.pid
test "$(readlink /proc/$(cat /run/hgn_hold.pid)/exe)" = /tmp/tc

# 2. An out-of-tree module named dummy, the in-tree driver's name, while the
#    packaged dummy.ko is on disk and not loaded. Before: Explained by the
#    kernel modules package.
modinfo -F intree dummy | grep -qx Y
! grep -q '^dummy ' /proc/modules
make -C kmod/impostor
insmod kmod/impostor/dummy.ko
grep '^dummy ' /proc/modules

# 3. The happy path beside them: bpftrace, run from its package, stays Known.
setsid bpftrace -e 'kprobe:do_unlinkat { }' </dev/null >/run/hgn_bpftrace.log 2>&1 &
for _ in $(seq 150); do grep -q 'do_unlinkat' /sys/kernel/debug/kprobes/list /sys/kernel/tracing/kprobe_events 2>/dev/null && break; sleep 0.2; done
sleep 1
