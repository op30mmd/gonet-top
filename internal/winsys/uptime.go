//go:build windows
// +build windows

package winsys

import (
	"syscall"
	"time"
)

var (
	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	procGetTickCount64 = kernel32.NewProc("GetTickCount64")
)

// GetSystemUptime returns the system uptime.
func GetSystemUptime() (time.Duration, error) {
	ret, _, _ := procGetTickCount64.Call()
	if ret == 0 {
		return 0, syscall.GetLastError()
	}
	return time.Duration(ret) * time.Millisecond, nil
}
