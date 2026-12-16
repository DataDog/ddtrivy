// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

//go:build !unix

package walker

import "os"

// openFlags open a file for reading.
const openFlags = os.O_RDONLY

func refused(error) bool { return false }

func fileError(error) bool { return false }
