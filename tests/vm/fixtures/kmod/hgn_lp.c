// SPDX-License-Identifier: GPL-2.0
/*
 * Test fixture: a livepatch replacing cmdline_proc_show, so /proc/cmdline reads
 * "hgn livepatched". With hide=1 it then deletes its own sysfs directory under
 * /sys/kernel/livepatch, staying registered and applied, the way a patch-based
 * rootkit would hide. Built and loaded only inside disposable test VMs.
 */
#include <linux/kernel.h>
#include <linux/livepatch.h>
#include <linux/module.h>
#include <linux/seq_file.h>

static bool hide;
module_param(hide, bool, 0444);
MODULE_PARM_DESC(hide, "remove the patch's /sys/kernel/livepatch directory after enabling");

static int hgn_cmdline_proc_show(struct seq_file *m, void *v)
{
	seq_puts(m, "hgn livepatched\n");
	return 0;
}

static struct klp_func hgn_funcs[] = {
	{ .old_name = "cmdline_proc_show", .new_func = hgn_cmdline_proc_show },
	{}
};

static struct klp_object hgn_objs[] = {
	{ .funcs = hgn_funcs }, /* NULL name: vmlinux */
	{}
};

static struct klp_patch hgn_patch = {
	.mod = THIS_MODULE,
	.objs = hgn_objs,
};

static int __init hgn_lp_init(void)
{
	int err = klp_enable_patch(&hgn_patch);

	if (err)
		return err;
	if (hide)
		kobject_del(&hgn_patch.kobj);
	return 0;
}

static void __exit hgn_lp_exit(void)
{
}

module_init(hgn_lp_init);
module_exit(hgn_lp_exit);
MODULE_LICENSE("GPL");
MODULE_INFO(livepatch, "Y");
MODULE_DESCRIPTION("huginn test fixture: livepatch, optionally hidden from sysfs");
