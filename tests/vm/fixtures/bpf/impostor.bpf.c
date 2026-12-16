// Socket filter named like systemd's programs, for a loader that wants its
// hook taken for systemd's. Loaded but never attached.
#define SEC(name) __attribute__((section(name), used))

SEC("socket")
int systemd_fake(void *skb)
{
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
