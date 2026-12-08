//go:build windows

package main

import "os"

// fileOwner: Windows rights are ACLs, not an owner id; Program Files already limits
// changes to administrators.
func fileOwner(os.FileInfo) (uint32, bool) { return 0, false }
