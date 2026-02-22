/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __KERN_ERROR_MONITOR_H
#define __KERN_ERROR_MONITOR_H

#define MAX_MSG_LEN     256
#define MAX_DEV_LEN     48
#define MAX_SUBSYS_LEN  16
#define TASK_COMM_LEN   16
#define KERN_ERR_LEVEL  3

/*
 * Event structure shared between BPF program and userspace daemon.
 * Sent via ring buffer when a KERN_ERR level message is detected.
 */
struct event {
	unsigned int pid;
	unsigned int level;
	unsigned int facility;
	unsigned int is_dev_err;
	unsigned long long ts_ns;
	char comm[TASK_COMM_LEN];
	char fmt[MAX_MSG_LEN];
	char dev_subsystem[MAX_SUBSYS_LEN];
	char dev_device[MAX_DEV_LEN];
};

#endif /* __KERN_ERROR_MONITOR_H */
