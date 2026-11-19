// SPDX-License-Identifier: GPL-2.0
/*
 * Test fixture: writes an inline jmp into security_socket_connect the way
 * eptile-style rootkits bypass hook APIs.  huginn should detect this as an
 * Inconsistent InlineHook.  Restores the original bytes on unload.
 * x86-64 only.  Built and loaded only inside disposable test VMs.
 */
#include <linux/in.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/net.h>
#include <linux/socket.h>
#include <linux/string.h>

#ifndef CONFIG_X86_64
#error "this fixture is x86-64 only"
#endif

#define TARGET		"security_socket_connect"
#define PATCH_LEN	5	/* e9 rel32 */
#define ENDBR64		"\xf3\x0f\x1e\xfa"
#define ENDBR64_LEN	4

/*
 * Hook: deny all AF_INET (IPv4) connects so the demo can show it
 * actively blocking traffic.  AF_NETLINK, AF_UNIX and AF_INET6 pass
 * through so SSH sessions and huginn's netlink collectors keep working.
 */
static int my_hook(struct socket *sock, struct sockaddr *address, int addrlen)
{
	if (addrlen >= (int)sizeof(sa_family_t) &&
	    address->sa_family == AF_INET)
		return -EPERM;
	return 0;
}

static void *target_addr;
static int   patch_off;		/* 0 or ENDBR64_LEN */
static u8    saved[PATCH_LEN];

typedef unsigned long (*kallsyms_lookup_name_t)(const char *name);
typedef int (*set_memory_fn_t)(unsigned long addr, int numpages);

static kallsyms_lookup_name_t my_kallsyms;
static set_memory_fn_t my_set_memory_rw;
static set_memory_fn_t my_set_memory_ro;

static int resolve_syms(void)
{
	struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
	int r = register_kprobe(&kp);

	if (r)
		return r;
	my_kallsyms = (kallsyms_lookup_name_t)kp.addr;
	unregister_kprobe(&kp);
	if (!my_kallsyms)
		return -ENOENT;

	/*
	 * set_memory_rw / set_memory_ro are not exported to modules but are
	 * present in the kernel; resolve them the same way.
	 */
	my_set_memory_rw = (set_memory_fn_t)my_kallsyms("set_memory_rw");
	my_set_memory_ro = (set_memory_fn_t)my_kallsyms("set_memory_ro");
	if (!my_set_memory_rw || !my_set_memory_ro)
		return -ENOENT;

	return 0;
}

static void write_bytes(void *dst, const void *src, int n)
{
	unsigned long page = (unsigned long)dst & PAGE_MASK;

	my_set_memory_rw(page, 1);
	memcpy(dst, src, n);
	my_set_memory_ro(page, 1);
}

static int __init inline_hook_init(void)
{
	u8 patch[PATCH_LEN];
	s32 rel;
	int r;

	r = resolve_syms();
	if (r) {
		pr_err("hgn_inline: failed to resolve symbols (%d)\n", r);
		return r;
	}

	target_addr = (void *)my_kallsyms(TARGET);
	if (!target_addr) {
		pr_err("hgn_inline: symbol %s not found\n", TARGET);
		return -ENOENT;
	}

	/*
	 * If the function starts with endbr64, patch after it so the
	 * IBT target marker is preserved and the kernel won't fault on
	 * indirect calls to this function during the test window.
	 */
	patch_off = memcmp(target_addr, ENDBR64, ENDBR64_LEN) == 0 ?
		ENDBR64_LEN : 0;

	memcpy(saved, (u8 *)target_addr + patch_off, PATCH_LEN);

	rel = (s32)((long)my_hook - ((long)target_addr + patch_off) - PATCH_LEN);
	patch[0] = 0xe9;
	memcpy(patch + 1, &rel, sizeof(rel));

	write_bytes((u8 *)target_addr + patch_off, patch, PATCH_LEN);
	pr_info("hgn_inline: patched %s+%d at %px -> my_hook %px\n",
		TARGET, patch_off, target_addr, my_hook);
	return 0;
}

static void __exit inline_hook_exit(void)
{
	if (target_addr)
		write_bytes((u8 *)target_addr + patch_off, saved, PATCH_LEN);
	pr_info("hgn_inline: restored %s\n", TARGET);
}

module_init(inline_hook_init);
module_exit(inline_hook_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("huginn inline-hook test fixture — disposable VMs only");
