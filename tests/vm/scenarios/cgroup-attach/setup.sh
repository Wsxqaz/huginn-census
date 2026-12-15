# Cgroup programs no process holds and nothing pins:
# - our own egress filter attached the old way (bpftool cgroup attach uses
#   BPF_PROG_ATTACH, so there is no link), then unpinned;
# - systemd's IP firewall on a transient unit (IPAddressDeny=).
mkdir -p /sys/fs/cgroup/hgn
bpftool prog load bpf/cgskb.bpf.o /sys/fs/bpf/hgn_cg
bpftool cgroup attach /sys/fs/cgroup/hgn egress pinned /sys/fs/bpf/hgn_cg multi
rm /sys/fs/bpf/hgn_cg
systemd-run --unit hgn-fw -p IPAddressDeny=any sleep infinity
for _ in $(seq 50); do bpftool cgroup show /sys/fs/cgroup/system.slice/hgn-fw.service | grep -q sd_fw && break; sleep 0.2; done
