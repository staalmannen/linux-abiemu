/* SPDX-License-Identifier: GPL-2.0 */
/* abi_p9net: what the files of the module share */
#ifndef ABIEMU_P9NET_H
#define ABIEMU_P9NET_H

#include <linux/fs.h>

struct dentry *p9net_add(struct dentry *parent, const char *name,
			 umode_t mode, const struct file_operations *fops,
			 void *priv);

/* tls.c: /net/tls */
int p9tls_init(void);
void p9tls_exit(void);
void p9tls_fill(struct dentry *root);	/* with p9net_lock held */
void p9tls_kill(void);

#endif
