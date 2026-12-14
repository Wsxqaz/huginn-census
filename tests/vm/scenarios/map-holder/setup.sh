# A program held by one process, and its config map held by another, which
# runs an executable of its own and can rewrite what the program does.
bpftool prog load bpf/mapprog.bpf.o /sys/fs/bpf/hgn_mapprog pinmaps /sys/fs/bpf/hgn_maps
setsid python3 bin/hold.py /sys/fs/bpf/hgn_mapprog /run/hgn_hold.pid </dev/null >/run/hgn_hold.log 2>&1 &
mkdir -p /opt/hgn && cp "$(readlink -f "$(command -v python3)")" /opt/hgn/tamper
PYTHONHOME=/usr setsid /opt/hgn/tamper bin/hold.py /sys/fs/bpf/hgn_maps/hgn_cfg /run/hgn_tamper.pid </dev/null >/run/hgn_tamper.log 2>&1 &
for _ in $(seq 100); do [ -s /run/hgn_hold.pid ] && [ -s /run/hgn_tamper.pid ] && break; sleep 0.1; done
cat /run/hgn_tamper.log
test -s /run/hgn_hold.pid
test -s /run/hgn_tamper.pid
