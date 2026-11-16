# A loaded, held bpf prog removed from prog_idr. The prog is held by a live
# process's fd (its pin removed), exactly like bpf-held, then the module removes
# its id from prog_idr. BPF_PROG_GET_NEXT_ID no longer enumerates it, while its
# kallsyms symbol and the holding fd still do.
bpftool prog load bpf/sockf.bpf.o /sys/fs/bpf/hgn_held
setsid python3 bin/hold.py /sys/fs/bpf/hgn_held /run/hgn_hold.pid </dev/null >/run/hgn_hold.log 2>&1 &
for _ in $(seq 100); do [ -s /run/hgn_hold.pid ] && break; sleep 0.1; done
test -s /run/hgn_hold.pid
test ! -e /sys/fs/bpf/hgn_held
id=$(bpftool prog show name hgn_sockf | head -1 | cut -d: -f1)
test -n "$id"
make -C kmod
insmod kmod/hgn_hook.ko hidebpf=$id
# Gone from the idr walk now, but its kallsyms symbol remains.
! bpftool prog show id "$id" 2>/dev/null
grep -q "bpf_prog_.*hgn_sockf" /proc/kallsyms
