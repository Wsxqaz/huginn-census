// cgroup_skb egress filter that lets everything through, with code of its
// own (a stack round trip) so its tag differs from cgskb's.
#define SEC(name) __attribute__((section(name), used))

SEC("cgroup_skb/egress")
int hgn_cgpass(void *skb)
{
	volatile int verdict = 1;
	return verdict & 1; // a range the verifier accepts (0-1)
}

char LICENSE[] SEC("license") = "GPL";
