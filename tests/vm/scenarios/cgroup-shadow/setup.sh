# A guard filter on a cgroup, attached with BPF_F_ALLOW_OVERRIDE, and a
# pass-everything filter attached in a cgroup below it, which replaces the
# guard for the processes there without detaching it. One process on each
# side.
mkdir -p /sys/fs/cgroup/hgn-guard/inside /sys/fs/cgroup/hgn-guard/escape
bpftool prog load bpf/cgskb.bpf.o /sys/fs/bpf/hgn_guard
bpftool cgroup attach /sys/fs/cgroup/hgn-guard egress pinned /sys/fs/bpf/hgn_guard override
bpftool prog load bpf/cgpass.bpf.o /sys/fs/bpf/hgn_pass
bpftool cgroup attach /sys/fs/cgroup/hgn-guard/escape egress pinned /sys/fs/bpf/hgn_pass override
setsid sh -c 'echo $$ > /sys/fs/cgroup/hgn-guard/inside/cgroup.procs; exec sleep infinity' </dev/null >/dev/null 2>&1 &
setsid sh -c 'echo $$ > /sys/fs/cgroup/hgn-guard/escape/cgroup.procs; exec sleep infinity' </dev/null >/dev/null 2>&1 &
for _ in $(seq 50); do grep -q . /sys/fs/cgroup/hgn-guard/inside/cgroup.procs && grep -q . /sys/fs/cgroup/hgn-guard/escape/cgroup.procs && break; sleep 0.1; done
grep -q . /sys/fs/cgroup/hgn-guard/escape/cgroup.procs
bpftool cgroup show /sys/fs/cgroup/hgn-guard/escape effective
