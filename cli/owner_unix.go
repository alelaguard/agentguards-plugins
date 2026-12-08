//go:build !windows

package main

import (
	"os"
	"syscall"
)

// fileOwner returns the owner's user id.
func fileOwner(st os.FileInfo) (uint32, bool) {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return s.Uid, true
	}
	return 0, false
}
