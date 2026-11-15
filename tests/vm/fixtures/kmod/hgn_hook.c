// SPDX-License-Identifier: GPL-2.0
/*
 * Test fixture: hooks do_unlinkat through ftrace the way ftrace-based rootkits
 * hook syscalls, and with hide=1 unlinks itself from the module list the way
 * they hide from lsmod. The callback does nothing. Built and loaded only inside
 * disposable test VMs.
 */
#include <linux/ftrace.h>
#include <linux/module.h>
#include <linux/string.h>

static bool hide;
module_param(hide, bool, 0444);
MODULE_PARM_DESC(hide, "unlink this module from the module list after loading");

static void notrace hgn_callback(unsigned long ip, unsigned long parent_ip,
				 struct ftrace_ops *op, struct ftrace_regs *fregs)
{
}

static struct ftrace_ops hgn_ops = {
	.func = hgn_callback,
};

static char target[] = "do_unlinkat";

static int __init hgn_init(void)
{
	int err = ftrace_set_filter(&hgn_ops, target, strlen(target), 0);

	if (err)
		return err;
	err = register_ftrace_function(&hgn_ops);
	if (err)
		return err;
	if (hide)
		list_del_init(&THIS_MODULE->list);
	return 0;
}

static void __exit hgn_exit(void)
{
	unregister_ftrace_function(&hgn_ops);
}

module_init(hgn_init);
module_exit(hgn_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("huginn test fixture: ftrace hook, optionally unlinked");
