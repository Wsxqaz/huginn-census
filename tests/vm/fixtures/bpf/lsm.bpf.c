// BPF LSM program on file_open that allows everything. bpftool attaches it
// and pins the link; on a kernel whose BPF LSM isn't active it attaches the
// same way, but the kernel never calls it.
#define SEC(name) __attribute__((section(name), used))

SEC("lsm/file_open")
int hgn_lsm_open(unsigned long long *ctx)
{
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
