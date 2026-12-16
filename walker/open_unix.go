// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

//go:build unix

package walker

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

// openFlags open a file for reading without blocking on a FIFO or a lease,
// and without making a terminal the controlling terminal of the process.
const openFlags = os.O_RDONLY | syscall.O_NONBLOCK | syscall.O_NOCTTY

// refused reports whether err, from an open with openFlags, means a file that
// an opener refuses: one under a write lease (EWOULDBLOCK), or a socket or a
// device without a driver (ENXIO, ENODEV, and EOPNOTSUPP on darwin).
func refused(err error) bool {
	return errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.ENXIO) ||
		errors.Is(err, syscall.ENODEV) || errors.Is(err, syscall.EOPNOTSUPP)
}

// scanErrnos are the errors of an open with openFlags that come from the
// scan rather than from the file: those of permission, which callers pass
// over, and those of the resources of the process, which a scan fails on.
var scanErrnos = []error{
	syscall.EACCES,
	syscall.EPERM,
	syscall.EMFILE,
	syscall.ENFILE,
	syscall.ENOMEM,
}

// fileError reports whether err, from an open with openFlags of a file that a
// stat found regular, can come from the file: a device swapped in since fails
// its open with any error of its driver, such as EIO or ENOSPC.
func fileError(err error) bool {
	if errors.Is(err, fs.ErrClosed) { // the root is closed
		return false
	}
	for _, e := range scanErrnos {
		if errors.Is(err, e) {
			return false
		}
	}
	return true
}
