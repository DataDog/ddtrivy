// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

package walker

import (
	"os"

	"golang.org/x/sys/unix"
)

// pseudo reports whether f lies on one of the file systems below, whose regular
// files can read without end, as /proc/self/pagemap does, or wait for data, as
// trace_pipe, the revision files of AppArmor and /proc/xen/xenbus do.
func pseudo(f *os.File) bool {
	c, err := f.SyscallConn()
	if err != nil {
		return false
	}
	var st unix.Statfs_t
	var serr error
	if err := c.Control(func(fd uintptr) { serr = unix.Fstatfs(int(fd), &st) }); err != nil || serr != nil {
		return false
	}
	switch uint32(st.Type) {
	case unix.PROC_SUPER_MAGIC, unix.SYSFS_MAGIC, unix.TRACEFS_MAGIC, unix.DEBUGFS_MAGIC, unix.SECURITYFS_MAGIC, unix.AAFS_MAGIC, unix.XENFS_SUPER_MAGIC:
		return true
	}
	return false
}
