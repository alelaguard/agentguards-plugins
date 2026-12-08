//go:build windows

package main

import (
	"fmt"
	"os/exec"
	"syscall"
	"unsafe"
)

const (
	detachedProcess        = 0x00000008
	createNewProcessGroup  = 0x00000200
	createBreakawayFromJob = 0x01000000
	moveFileDelayUntilBoot = 0x4
)

var moveFileExW = syscall.NewLazyDLL("kernel32.dll").NewProc("MoveFileExW")

// removeAfterExit deletes dir, which still holds the running exe, once this program has
// exited: a detached cmd.exe waits a few seconds, then removes the folder. As a fallback
// (an IT agent may end every process the uninstall started), Windows is also asked to
// delete the exe and the folder at the next restart.
func removeAfterExit(dir, exe string) error {
	for _, p := range []string{exe, dir} { // the file first: only an empty folder can go
		if ptr, err := syscall.UTF16PtrFromString(p); err == nil {
			_, _, _ = moveFileExW.Call(uintptr(unsafe.Pointer(ptr)), 0, moveFileDelayUntilBoot)
		}
	}
	cmdExe := winTool("cmd")
	line := fmt.Sprintf(`"%s" /d /c ""%s" -n 5 127.0.0.1 >nul & rmdir /s /q "%s""`, cmdExe, winTool("ping"), dir)
	start := func(flags uint32) error {
		c := exec.Command(cmdExe)
		c.SysProcAttr = &syscall.SysProcAttr{CmdLine: line, HideWindow: true, CreationFlags: flags}
		if err := c.Start(); err != nil {
			return err
		}
		return c.Process.Release()
	}
	// Outlive an IT agent's job object if it allows that; otherwise start it plainly.
	if err := start(detachedProcess | createNewProcessGroup | createBreakawayFromJob); err == nil {
		return nil
	}
	return start(detachedProcess | createNewProcessGroup)
}
