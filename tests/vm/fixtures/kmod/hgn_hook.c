// SPDX-License-Identifier: GPL-2.0
/*
 * Test fixture: hooks do_unlinkat through ftrace the way ftrace-based rootkits
 * hook syscalls, with nf=1 also adds a netfilter hook on ipv4 local_in in the
 * initial namespace, with nfdev=1 a netdev ingress hook on lo, with kp=1 a kprobe and a kretprobe on vfs_rmdir (one
 * address, so the kernel aggregates them), with tp=1 a probe on the
 * sched_process_fork tracepoint, with tpcall=1 points the static call of the
 * unused sched_kthread_stop_ret tracepoint at its own function without
 * registering a probe, with lsm_table=<address of static_calls_table> (6.12+)
 * claims a free file_open slot of the LSM static call table the way a rootkit
 * would, with nb=1 a keyboard notifier and a module notifier (a keylogger's
 * and a module-tamperer's way in), and with hide=1 unlinks itself from the module list the way they hide
 * from lsmod. The hooks do nothing. Built and loaded only inside
 * disposable test VMs.
 */
#include <linux/ftrace.h>
#include <linux/keyboard.h>
#include <linux/kprobes.h>
#include <linux/lsm_hooks.h>
#include <linux/module.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/static_call.h>
#include <linux/string.h>
#include <linux/tracepoint.h>
#include <net/net_namespace.h>

static bool hide;
module_param(hide, bool, 0444);
MODULE_PARM_DESC(hide, "unlink this module from the module list after loading");

static bool nf;
module_param(nf, bool, 0444);
MODULE_PARM_DESC(nf, "also register a netfilter hook on ipv4 local_in");

static bool nfdev;
module_param(nfdev, bool, 0444);
MODULE_PARM_DESC(nfdev, "also register a netdev ingress hook on lo");

static bool kp;
module_param(kp, bool, 0444);
MODULE_PARM_DESC(kp, "also register a kprobe and a kretprobe on vfs_rmdir");

static bool tp;
module_param(tp, bool, 0444);
MODULE_PARM_DESC(tp, "also register a probe on the sched_process_fork tracepoint");

static bool tpcall;
module_param(tpcall, bool, 0444);
MODULE_PARM_DESC(tpcall, "also patch the static call of the sched_kthread_stop_ret tracepoint");

static bool nb;
module_param(nb, bool, 0444);
MODULE_PARM_DESC(nb, "also register a keyboard notifier and a module notifier");

static unsigned long lsm_table;
module_param(lsm_table, ulong, 0444);
MODULE_PARM_DESC(lsm_table, "address of static_calls_table: take a free file_open slot");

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

static unsigned int hgn_nf_ingress(void *priv, struct sk_buff *skb,
				   const struct nf_hook_state *state)
{
	return NF_ACCEPT;
}

static struct nf_hook_ops hgn_nfdev_ops = {
	.hook = hgn_nf_ingress,
	.pf = NFPROTO_NETDEV,
	.hooknum = NF_NETDEV_INGRESS,
	.priority = 78,
};

static int hgn_register_nfdev(void)
{
	int err;

	if (!nfdev)
		return 0;
	hgn_nfdev_ops.dev = dev_get_by_name(&init_net, "lo");
	if (!hgn_nfdev_ops.dev)
		return -ENODEV;
	err = nf_register_net_hook(&init_net, &hgn_nfdev_ops);
	if (err)
		dev_put(hgn_nfdev_ops.dev);
	return err;
}

static void hgn_unregister_nfdev(void)
{
	if (!nfdev)
		return;
	nf_unregister_net_hook(&init_net, &hgn_nfdev_ops);
	dev_put(hgn_nfdev_ops.dev);
}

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

static void hgn_tp_probe(void *data, struct task_struct *parent,
			 struct task_struct *child)
{
}

static void hgn_tp_hijack(void *data, int ret)
{
}

static struct tracepoint *hgn_fork_tp, *hgn_stop_tp;

static void hgn_find_tp(struct tracepoint *t, void *priv)
{
	if (!strcmp(t->name, "sched_process_fork"))
		hgn_fork_tp = t;
	if (!strcmp(t->name, "sched_kthread_stop_ret"))
		hgn_stop_tp = t;
}

/*
 * The tracepoint's static branch stays off, so nothing ever calls the patched
 * static call.
 */
static int hgn_patch_call(void *func)
{
	if (!hgn_stop_tp || !hgn_stop_tp->static_call_key)
		return -ENOENT;
	__static_call_update(hgn_stop_tp->static_call_key,
			     hgn_stop_tp->static_call_tramp, func);
	return 0;
}

static int hgn_register_tp(void)
{
	int err = 0;

	for_each_kernel_tracepoint(hgn_find_tp, NULL);
	if (tp) {
		if (!hgn_fork_tp)
			return -ENOENT;
		err = tracepoint_probe_register(hgn_fork_tp, hgn_tp_probe, NULL);
		if (err)
			return err;
	}
	if (tpcall) {
		err = hgn_patch_call(hgn_tp_hijack);
		if (err && tp)
			tracepoint_probe_unregister(hgn_fork_tp, hgn_tp_probe, NULL);
	}
	return err;
}

static void hgn_unregister_tp(void)
{
	if (tpcall)
		hgn_patch_call(hgn_stop_tp->iterator);
	if (tp)
		tracepoint_probe_unregister(hgn_fork_tp, hgn_tp_probe, NULL);
}

static int hgn_kbd(struct notifier_block *nb, unsigned long action, void *data)
{
	return NOTIFY_OK;
}

static int hgn_mod(struct notifier_block *nb, unsigned long action, void *data)
{
	return NOTIFY_OK;
}

static struct notifier_block hgn_kbd_nb = { .notifier_call = hgn_kbd };
static struct notifier_block hgn_mod_nb = { .notifier_call = hgn_mod };

static int hgn_register_nb(void)
{
	int err;

	if (!nb)
		return 0;
	err = register_keyboard_notifier(&hgn_kbd_nb);
	if (err)
		return err;
	err = register_module_notifier(&hgn_mod_nb);
	if (err)
		unregister_keyboard_notifier(&hgn_kbd_nb);
	return err;
}

static void hgn_unregister_nb(void)
{
	if (!nb)
		return;
	unregister_module_notifier(&hgn_mod_nb);
	unregister_keyboard_notifier(&hgn_kbd_nb);
}

#ifdef MAX_LSM_COUNT
static int hgn_lsm_file_open(struct file *file)
{
	return 0;
}

static struct lsm_static_call *hgn_lsm_slot;

/*
 * Point a slot no LSM claimed at our function and turn it on, without a
 * security_hook_list. The function allows everything.
 */
static int hgn_lsm_take(void)
{
	struct lsm_static_call *scall;
	int i;

	if (!lsm_table)
		return 0;
	scall = ((struct lsm_static_calls_table *)lsm_table)->file_open;
	for (i = 0; i < MAX_LSM_COUNT; i++, scall++) {
		if (!scall->hl && !static_key_enabled(&scall->active->key)) {
			__static_call_update(scall->key, scall->trampoline,
					     hgn_lsm_file_open);
			static_branch_enable(scall->active);
			hgn_lsm_slot = scall;
			return 0;
		}
	}
	return -ENOSPC;
}

static void hgn_lsm_release(void)
{
	if (!hgn_lsm_slot)
		return;
	static_branch_disable(hgn_lsm_slot->active);
	__static_call_update(hgn_lsm_slot->key, hgn_lsm_slot->trampoline, NULL);
}
#else
static int hgn_lsm_take(void)
{
	return lsm_table ? -EOPNOTSUPP : 0;
}

static void hgn_lsm_release(void)
{
}
#endif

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
	if (tp || tpcall) {
		err = hgn_register_tp();
		if (err) {
			if (kp) {
				unregister_kretprobe(&hgn_krp);
				unregister_kprobe(&hgn_kp);
			}
			if (nf)
				nf_unregister_net_hook(&init_net, &hgn_nf_ops);
			unregister_ftrace_function(&hgn_ops);
			return err;
		}
	}
	err = hgn_register_nb();
	if (!err) {
		err = hgn_lsm_take();
		if (err)
			hgn_unregister_nb();
	}
	if (!err) {
		err = hgn_register_nfdev();
		if (err) {
			hgn_lsm_release();
			hgn_unregister_nb();
		}
	}
	if (err) {
		if (tp || tpcall)
			hgn_unregister_tp();
		if (kp) {
			unregister_kretprobe(&hgn_krp);
			unregister_kprobe(&hgn_kp);
		}
		if (nf)
			nf_unregister_net_hook(&init_net, &hgn_nf_ops);
		unregister_ftrace_function(&hgn_ops);
		return err;
	}
	if (hide)
		list_del_init(&THIS_MODULE->list);
	return 0;
}

static void __exit hgn_exit(void)
{
	hgn_unregister_nfdev();
	hgn_lsm_release();
	hgn_unregister_nb();
	if (tp || tpcall)
		hgn_unregister_tp();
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
MODULE_DESCRIPTION("huginn test fixture: ftrace, netfilter, kprobe, tracepoint, LSM and notifier hooks, optionally unlinked");
