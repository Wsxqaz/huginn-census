// Socket filter that reads its verdict from a map: whoever holds the map
// decides what it does.
#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

struct {
	__uint(type, 2); // BPF_MAP_TYPE_ARRAY
	__uint(max_entries, 1);
	__type(key, int);
	__type(value, long);
} hgn_cfg SEC(".maps");

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;

SEC("socket")
int hgn_mapprog(void *skb)
{
	int k = 0;
	long *v = bpf_map_lookup_elem(&hgn_cfg, &k);
	return v && *v ? 0 : -1;
}

char LICENSE[] SEC("license") = "GPL";
