// cgroup_skb egress filter that lets everything through, for attaching to a
// cgroup the old way (BPF_PROG_ATTACH), which makes no link.
#define SEC(name) __attribute__((section(name), used))

SEC("cgroup_skb/egress")
int hgn_cgskb(void *skb)
{
	return 1;
}

char LICENSE[] SEC("license") = "GPL";
