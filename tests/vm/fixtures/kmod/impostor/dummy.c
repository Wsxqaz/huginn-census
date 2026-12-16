// SPDX-License-Identifier: GPL-2.0
/*
 * Test fixture: an out-of-tree module that takes the name of the kernel's
 * in-tree dummy network driver, so a lookup by name finds the packaged
 * dummy.ko and its package. It registers nothing. Built and loaded only
 * inside disposable test VMs.
 */
#include <linux/module.h>

static int __init impostor_init(void)
{
	return 0;
}

static void __exit impostor_exit(void)
{
}

module_init(impostor_init);
module_exit(impostor_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("huginn test fixture: not the dummy network driver");
