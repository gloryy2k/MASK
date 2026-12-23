//go:build !windows

package core

import (
	"os"
	"syscall"
)

// processAlive checks pid via signal 0 (no-op signal, delivery check only) -
// os.FindProcess always succeeds on Unix regardless of whether pid exists.
func processAlive(pid int) bool {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return proc.Signal(syscall.Signal(0)) == nil
}
