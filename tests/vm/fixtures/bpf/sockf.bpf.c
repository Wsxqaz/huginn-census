// Socket filter that is loaded but never attached: a hook with no attach point.
#define SEC(name) __attribute__((section(name), used))

SEC("socket")
int hgn_sockf(void *skb)
{
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
