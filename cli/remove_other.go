//go:build !windows

package main

import "errors"

// removeAfterExit is only needed on Windows, where a running exe can't be deleted.
func removeAfterExit(dir, exe string) error {
	return errors.New("not needed on this system")
}
