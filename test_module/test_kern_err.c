// SPDX-License-Identifier: GPL-2.0
/*
 * test_kern_err.c - Test kernel module for kern_error_monitor
 *
 * Generates KERN_ERR messages via printk() and pr_err() when loaded.
 * Load this module while kern_error_monitor is running to verify detection.
 */
#include <linux/module.h>
#include <linux/kernel.h>

static int __init test_kern_err_init(void)
{
	pr_info("test_kern_err: module loaded, generating test errors\n");

	/* Test 1: printk with KERN_ERR */
	printk(KERN_ERR "test_kern_err: [TEST 1] printk KERN_ERR message\n");

	/* Test 2: pr_err (macro that expands to printk KERN_ERR) */
	pr_err("test_kern_err: [TEST 2] pr_err message, code=%d\n", -ENOMEM);

	/* Test 3: Another pr_err with different format */
	pr_err("test_kern_err: [TEST 3] simulated device failure on irq %d\n", 42);

	/* This should NOT be caught (KERN_WARNING, not KERN_ERR) */
	pr_warn("test_kern_err: [NO MATCH] this is a warning, not an error\n");

	/* This should NOT be caught (KERN_INFO) */
	pr_info("test_kern_err: [NO MATCH] this is info, not an error\n");

	return 0;
}

static void __exit test_kern_err_exit(void)
{
	pr_info("test_kern_err: module unloaded\n");
}

module_init(test_kern_err_init);
module_exit(test_kern_err_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Test");
MODULE_DESCRIPTION("Test module for kern_error_monitor BPF program");
