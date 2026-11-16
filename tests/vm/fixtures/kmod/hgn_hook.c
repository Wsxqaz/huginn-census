// SPDX-License-Identifier: GPL-2.0
/*
 * Test fixture: hooks do_unlinkat through ftrace the way ftrace-based rootkits
 * hook syscalls, with nf=1 also adds a netfilter hook on ipv4 local_in in the
 * initial namespace, with kp=1 a kprobe and a kretprobe on vfs_rmdir (one
 * address, so the kernel aggregates them), and with hide=1 unlinks itself from the module list the way
 * they hide from lsmod. The hooks do nothing. Built and loaded only inside
 * disposable test VMs.
 */
#include <linux/ftrace.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/string.h>
#include <net/net_namespace.h>

static bool hide;
module_param(hide, bool, 0444);
MODULE_PARM_DESC(hide, "unlink this module from the module list after loading");

static bool nf;
module_param(nf, bool, 0444);
MODULE_PARM_DESC(nf, "also register a netfilter hook on ipv4 local_in");

static bool kp;
module_param(kp, bool, 0444);
MODULE_PARM_DESC(kp, "also register a kprobe and a kretprobe on vfs_rmdir");

static void notrace hgn_callback(unsigned long ip, unsigned long parent_ip,
				 struct ftrace_ops *op, struct ftrace_regs *fregs)
{
}

static struct ftrace_ops hgn_ops = {
	.func = hgn_callback,
};

static char target[] = "do_unlinkat";

static unsigned int hgn_nf_hook(void *priv, struct sk_buff *skb,
				const struct nf_hook_state *state)
{
	return NF_ACCEPT;
}

static struct nf_hook_ops hgn_nf_ops = {
	.hook = hgn_nf_hook,
	.pf = NFPROTO_IPV4,
	.hooknum = NF_INET_LOCAL_IN,
	.priority = 77,
};

static int hgn_kp_pre(struct kprobe *p, struct pt_regs *regs)
{
	return 0;
}

static int hgn_kret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	return 0;
}

static struct kprobe hgn_kp = {
	.symbol_name = "vfs_rmdir",
	.pre_handler = hgn_kp_pre,
};

static struct kretprobe hgn_krp = {
	.kp.symbol_name = "vfs_rmdir",
	.handler = hgn_kret,
};

static int hgn_register_kprobes(void)
{
	int err = register_kprobe(&hgn_kp);

	if (err)
		return err;
	err = register_kretprobe(&hgn_krp);
	if (err)
		unregister_kprobe(&hgn_kp);
	return err;
}

static int __init hgn_init(void)
{
	int err = ftrace_set_filter(&hgn_ops, target, strlen(target), 0);

	if (err)
		return err;
	err = register_ftrace_function(&hgn_ops);
	if (err)
		return err;
	if (nf) {
		err = nf_register_net_hook(&init_net, &hgn_nf_ops);
		if (err) {
			unregister_ftrace_function(&hgn_ops);
			return err;
		}
	}
	if (kp) {
		err = hgn_register_kprobes();
		if (err) {
			if (nf)
				nf_unregister_net_hook(&init_net, &hgn_nf_ops);
			unregister_ftrace_function(&hgn_ops);
			return err;
		}
	}
	if (hide)
		list_del_init(&THIS_MODULE->list);
	return 0;
}

static void __exit hgn_exit(void)
{
	if (kp) {
		unregister_kretprobe(&hgn_krp);
		unregister_kprobe(&hgn_kp);
	}
	if (nf)
		nf_unregister_net_hook(&init_net, &hgn_nf_ops);
	unregister_ftrace_function(&hgn_ops);
}

module_init(hgn_init);
module_exit(hgn_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("huginn test fixture: ftrace, netfilter and kprobe hooks, optionally unlinked");
