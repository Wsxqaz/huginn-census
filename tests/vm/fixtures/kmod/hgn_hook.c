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
#include <linux/hash.h>
#include <linux/idr.h>
#include <linux/keyboard.h>
#include <linux/kprobes.h>
#include <linux/lsm_hooks.h>
#include <linux/module.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/ptrace.h>
#include <linux/seq_file.h>
#include <linux/static_call.h>
#include <linux/string.h>
#include <linux/tracepoint.h>
#include <linux/uaccess.h>
#include <net/net_namespace.h>

static bool hide;
module_param(hide, bool, 0444);
MODULE_PARM_DESC(hide, "unlink this module from the module list after loading");

static bool nf;
module_param(nf, bool, 0444);
MODULE_PARM_DESC(nf, "also register a netfilter hook on ipv4 local_in");

static bool nfpatch;
module_param(nfpatch, bool, 0444);
MODULE_PARM_DESC(nfpatch, "register an ipv4 local_in hook, then overwrite its live hook entry in place");

static bool hidenf;
module_param(hidenf, bool, 0444);
MODULE_PARM_DESC(hidenf, "hide the ipv4 local_in hook from the nfnetlink_hook dump (implies nf)");

static bool nfdev;
module_param(nfdev, bool, 0444);
MODULE_PARM_DESC(nfdev, "also register a netdev ingress hook on lo");

static bool kp;
module_param(kp, bool, 0444);
MODULE_PARM_DESC(kp, "also register a kprobe and a kretprobe on vfs_rmdir");

static bool hidekp;
module_param(hidekp, bool, 0444);
MODULE_PARM_DESC(hidekp, "hide the vfs_rmdir kprobe bucket from kprobes/list (implies kp)");

static bool tp;
module_param(tp, bool, 0444);
MODULE_PARM_DESC(tp, "also register a probe on the sched_process_fork tracepoint");

static bool tpcall;
module_param(tpcall, bool, 0444);
MODULE_PARM_DESC(tpcall, "also patch the static call of the sched_kthread_stop_ret tracepoint");

static bool nb;
module_param(nb, bool, 0444);
MODULE_PARM_DESC(nb, "also register a keyboard notifier and a module notifier");

static bool hideft;
module_param(hideft, bool, 0444);
MODULE_PARM_DESC(hideft, "unlink the do_unlinkat ftrace hook from ftrace_ops_list, leaving the site patched");

static int hidebpf;
module_param(hidebpf, int, 0444);
MODULE_PARM_DESC(hidebpf, "remove this bpf prog id from prog_idr (the prog must be loaded and held elsewhere)");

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

/*
 * In-place patch: register a normal hook whose nf_hook_ops names hgn_nf_orig,
 * then overwrite the live nf_hook_entry's function pointer to hgn_nf_patched.
 * nfnetlink_hook dumps the ops, so it still reports hgn_nf_orig; the kernel's
 * packet path and huginn's memory walk read the entry, which now points at
 * hgn_nf_patched. This is a hook rewritten in place after registration.
 */
static unsigned int hgn_nf_orig(void *priv, struct sk_buff *skb,
				const struct nf_hook_state *state)
{
	return NF_ACCEPT;
}

static unsigned int hgn_nf_patched(void *priv, struct sk_buff *skb,
				   const struct nf_hook_state *state)
{
	return NF_ACCEPT;
}

static struct nf_hook_ops hgn_nfpatch_ops = {
	.hook = hgn_nf_orig,
	.pf = NFPROTO_IPV4,
	.hooknum = NF_INET_LOCAL_IN,
	.priority = 79,
};

/* Rewrite the entry whose function is `from` to `to`, in init_net's
 * ipv4 local_in table. Returns 0 if the entry was found. */
static int hgn_nf_rewrite(nf_hookfn *from, nf_hookfn *to)
{
	struct nf_hook_entries *e;
	int i, ret = -ENOENT;

	rcu_read_lock();
	e = rcu_dereference(init_net.nf.hooks_ipv4[NF_INET_LOCAL_IN]);
	if (e) {
		for (i = 0; i < e->num_hook_entries; i++) {
			if (e->hooks[i].hook == from) {
				WRITE_ONCE(e->hooks[i].hook, to);
				ret = 0;
				break;
			}
		}
	}
	rcu_read_unlock();
	return ret;
}

static int hgn_nf_register_patch(void)
{
	int err;

	if (!nfpatch)
		return 0;
	err = nf_register_net_hook(&init_net, &hgn_nfpatch_ops);
	if (err)
		return err;
	err = hgn_nf_rewrite(hgn_nf_orig, hgn_nf_patched);
	if (err)
		nf_unregister_net_hook(&init_net, &hgn_nfpatch_ops);
	return err;
}

static void hgn_nf_unregister_patch(void)
{
	if (!nfpatch)
		return;
	/* Restore the original pointer before the table is torn down. */
	hgn_nf_rewrite(hgn_nf_patched, hgn_nf_orig);
	nf_unregister_net_hook(&init_net, &hgn_nfpatch_ops);
}

/*
 * Hide the ipv4 local_in hook from nfnetlink_hook's dump. nfnetlink_hook emits
 * one netlink attribute per hook through nfnl_hook_dump_one(skb, ctx, ops,
 * family); an IPMODIFY ftrace op on it redirects the call to a no-op whenever
 * ops is ours, so the dump omits the hook while it stays in the namespace's
 * nf_hook_entries table. This is what huginn's memory-vs-nfnetlink count check
 * exists to catch. Needs nfnetlink_hook loaded.
 */
static int notrace hgn_dump_skip(void)
{
	return 0;
}

/*
 * The emit function is an isra clone (nfnl_hook_dump_one.isra.N) whose argument
 * order the compiler may have changed, so match the nf_hook_ops by scanning the
 * first few arguments and safely reading each one's hook field at its struct
 * offset, rather than trusting a fixed position.
 */
static void notrace hgn_hide_nf_fn(unsigned long ip, unsigned long parent_ip,
				   struct ftrace_ops *op, struct ftrace_regs *fregs)
{
	struct pt_regs *regs = ftrace_get_regs(fregs);
	int i;

	if (!regs)
		return;
	for (i = 0; i < 5; i++) {
		unsigned long arg = regs_get_kernel_argument(regs, i);
		nf_hookfn *hook;

		if (!arg)
			continue;
		if (copy_from_kernel_nofault(&hook,
		    (void *)(arg + offsetof(struct nf_hook_ops, hook)),
		    sizeof(hook)))
			continue;
		if (hook == hgn_nf_hook) {
			instruction_pointer_set(regs, (unsigned long)hgn_dump_skip);
			return;
		}
	}
}

static struct ftrace_ops hgn_hide_nf_ops = {
	.func = hgn_hide_nf_fn,
	.flags = FTRACE_OPS_FL_SAVE_REGS | FTRACE_OPS_FL_IPMODIFY,
};

static int hgn_hide_nf_start(void)
{
	char fn[] = "nfnl_hook_dump_one*";	/* matches the isra clone too */
	int err;

	if (!hidenf)
		return 0;
	err = ftrace_set_filter(&hgn_hide_nf_ops, fn, strlen(fn), 0);
	if (err)
		return err;
	return register_ftrace_function(&hgn_hide_nf_ops);
}

static void hgn_hide_nf_stop(void)
{
	if (hidenf)
		unregister_ftrace_function(&hgn_hide_nf_ops);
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

/*
 * Hide the vfs_rmdir kprobe from kprobes/list. show_kprobe_addr(seq, v) prints
 * the probes in one kprobe_table bucket, where v points at the bucket index.
 * An IPMODIFY ftrace op on it redirects the call to a no-op for the bucket our
 * probe hashes into, so the probe never reaches the file while it stays in
 * kprobe_table. This is the seq_file hiding huginn's kprobe_table-vs-list
 * count check exists to catch.
 */
#define HGN_KPROBE_HASH_BITS 6	/* KPROBE_HASH_BITS, from kernel/kprobes.c */

static u32 hgn_kp_bucket;

static int notrace hgn_show_skip(struct seq_file *pi, void *v)
{
	return 0;
}

static void notrace hgn_hide_kp_fn(unsigned long ip, unsigned long parent_ip,
				   struct ftrace_ops *op, struct ftrace_regs *fregs)
{
	struct pt_regs *regs = ftrace_get_regs(fregs);
	loff_t *pos;

	if (!regs)
		return;
	pos = (loff_t *)regs_get_kernel_argument(regs, 1);
	if (*pos == hgn_kp_bucket)
		instruction_pointer_set(regs, (unsigned long)hgn_show_skip);
}

static struct ftrace_ops hgn_hide_kp_ops = {
	.func = hgn_hide_kp_fn,
	.flags = FTRACE_OPS_FL_SAVE_REGS | FTRACE_OPS_FL_IPMODIFY,
};

static int hgn_hide_kp_start(void)
{
	char fn[] = "show_kprobe_addr";
	int err;

	if (!hidekp)
		return 0;
	hgn_kp_bucket = hash_ptr(hgn_kp.addr, HGN_KPROBE_HASH_BITS);
	err = ftrace_set_filter(&hgn_hide_kp_ops, fn, strlen(fn), 0);
	if (err)
		return err;
	return register_ftrace_function(&hgn_hide_kp_ops);
}

static void hgn_hide_kp_stop(void)
{
	if (hidekp)
		unregister_ftrace_function(&hgn_hide_kp_ops);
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

/*
 * A few of the hides reach symbols that are not exported to modules
 * (prog_idr, ftrace_ops_list). Resolve kallsyms_lookup_name once through a
 * throwaway kprobe, the way out-of-tree modules do, and use it to find them.
 */
static unsigned long (*hgn_lookup_name)(const char *name);

static int hgn_resolver_init(void)
{
	struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };

	if (!hideft && !hidebpf)
		return 0;
	if (register_kprobe(&kp))
		return -ENOENT;
	hgn_lookup_name = (void *)kp.addr;
	unregister_kprobe(&kp);
	return hgn_lookup_name ? 0 : -ENOENT;
}

/*
 * Remove a loaded, held bpf prog from prog_idr. BPF_PROG_GET_NEXT_ID walks that
 * idr, so the prog drops out of huginn's group A, while its kallsyms symbol
 * (group B) and the fd a process holds (group C) still show it. That split is
 * what check_bpf_visibility flags.
 */
static int hgn_hide_bpf(void)
{
	struct idr *idr;
	spinlock_t *lock;

	if (!hidebpf)
		return 0;
	idr = (struct idr *)hgn_lookup_name("prog_idr");
	lock = (spinlock_t *)hgn_lookup_name("prog_idr_lock");
	if (!idr || !lock)
		return -ENOENT;
	spin_lock_bh(lock);
	idr_remove(idr, hidebpf);
	spin_unlock_bh(lock);
	return 0;
}

/*
 * Unlink the do_unlinkat ftrace hook from ftrace_ops_list without going through
 * the ftrace update path, so the call site stays patched and enabled_functions
 * still lists it, but the list walk kmem_ftrace_ops follows no longer finds an
 * ops covering it. Re-linked before the module unregisters the hook.
 */
static struct ftrace_ops *hgn_ft_end;
static bool hgn_ft_unlinked;

static int hgn_hide_ft_start(void)
{
	struct ftrace_ops **pp;
	unsigned long head, end;

	if (!hideft)
		return 0;
	head = hgn_lookup_name("ftrace_ops_list");
	end = hgn_lookup_name("ftrace_list_end");
	if (!head || !end)
		return -ENOENT;
	hgn_ft_end = (struct ftrace_ops *)end;
	pp = (struct ftrace_ops **)head;
	while (*pp != &hgn_ops && *pp != hgn_ft_end)
		pp = (struct ftrace_ops **)&(*pp)->next;
	if (*pp != &hgn_ops)
		return -ENOENT;
	WRITE_ONCE(*pp, hgn_ops.next);
	hgn_ft_unlinked = true;
	return 0;
}

static void hgn_hide_ft_stop(void)
{
	struct ftrace_ops **pp;
	unsigned long head;

	if (!hgn_ft_unlinked)
		return;
	head = hgn_lookup_name("ftrace_ops_list");
	if (head) {
		pp = (struct ftrace_ops **)head;
		hgn_ops.next = *pp;	/* re-link at the head before unregister */
		WRITE_ONCE(*pp, &hgn_ops);
	}
	hgn_ft_unlinked = false;
}

static int __init hgn_init(void)
{
	int err;

	if (hidekp)
		kp = true;	/* the hide needs the probe it hides */
	if (hidenf)
		nf = true;	/* the hide needs the hook it hides */
	err = ftrace_set_filter(&hgn_ops, target, strlen(target), 0);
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
	if (!err) {
		err = hgn_nf_register_patch();
		if (err) {
			hgn_unregister_nfdev();
			hgn_lsm_release();
			hgn_unregister_nb();
		}
	}
	if (!err) {
		err = hgn_hide_kp_start();
		if (err) {
			hgn_nf_unregister_patch();
			hgn_unregister_nfdev();
			hgn_lsm_release();
			hgn_unregister_nb();
		}
	}
	if (!err) {
		err = hgn_hide_nf_start();
		if (err) {
			hgn_hide_kp_stop();
			hgn_nf_unregister_patch();
			hgn_unregister_nfdev();
			hgn_lsm_release();
			hgn_unregister_nb();
		}
	}
	if (!err) {
		err = hgn_resolver_init();
		if (!err)
			err = hgn_hide_bpf();
		if (!err)
			err = hgn_hide_ft_start();
		if (err) {
			hgn_hide_ft_stop();
			hgn_hide_nf_stop();
			hgn_hide_kp_stop();
			hgn_nf_unregister_patch();
			hgn_unregister_nfdev();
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
	hgn_hide_ft_stop();
	hgn_hide_nf_stop();
	hgn_hide_kp_stop();
	hgn_nf_unregister_patch();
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
