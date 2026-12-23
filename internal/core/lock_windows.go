//go:build windows

package core

import "os"

// processAlive on Windows: os.FindProcess itself calls OpenProcess, which
// already fails if pid doesn't exist - no separate signal check available
// (syscall.Signal isn't meaningful here).
func processAlive(pid int) bool {
	_, err := os.FindProcess(pid)
	return err == nil
}
