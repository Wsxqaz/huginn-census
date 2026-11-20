// Socket filter that calls a BPF-to-BPF function. The kernel JITs the helper as
// a subprogram with its own tag and kallsyms symbol, but only the program as a
// whole is in the prog IDR.
#define SEC(name) __attribute__((section(name), used))

static __attribute__((noinline)) int hgn_subprog_helper(int x)
{
	return x * 3 + 1;
}

SEC("socket")
int hgn_subprog(void *skb)
{
	volatile int x = 7;

	return hgn_subprog_helper(x) & 1;
}

char LICENSE[] SEC("license") = "GPL";
