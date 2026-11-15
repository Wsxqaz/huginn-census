# Program whose only reference is a live process's fd (pin removed after opening).
bpftool prog load bpf/sockf.bpf.o /sys/fs/bpf/hgn_held
setsid python3 bin/hold.py /sys/fs/bpf/hgn_held /run/hgn_hold.pid </dev/null >/run/hgn_hold.log 2>&1 &
for _ in $(seq 100); do [ -s /run/hgn_hold.pid ] && break; sleep 0.1; done
test -s /run/hgn_hold.pid
test ! -e /sys/fs/bpf/hgn_held
