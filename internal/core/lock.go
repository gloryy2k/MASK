package core

import (
	"errors"
	"os"
	"strconv"
	"strings"
)

// ErrLocked means another mask process already holds the project's lock.
var ErrLocked = errors.New("core: project is locked by another mask process")

// Lock is a project-level advisory lock - not OS-level flock, just a PID
// file. ProjectConfig's own mutex (project.go) only serializes within one
// process; this is what stops a second OS process (a one-shot CLI command,
// or a long-lived `mask serve`) from mutating the same project at the same
// time. A stale lock (owner PID no longer running, e.g. after a crash) is
// reclaimed automatically rather than wedging the project forever.
type Lock struct {
	path string
}

// AcquireLock creates the file at path holding the caller's PID, or
// reclaims it if the previous owner process is no longer running. Two
// different paths are independent locks even in the same project dir - e.g.
// ProjectConfig.Save's short per-write lock vs. `mask serve`'s separate
// lock held for its whole process life (so the daemon can still Save()
// without self-deadlocking on its own lock).
func AcquireLock(path string) (*Lock, error) {
	if err := createLockFile(path); err != nil {
		if !os.IsExist(err) {
			return nil, err
		}
		if !lockIsStale(path) {
			return nil, ErrLocked
		}
		_ = os.Remove(path)
		if err := createLockFile(path); err != nil {
			return nil, ErrLocked
		}
	}
	return &Lock{path: path}, nil
}

// Release removes the lock file. Safe to call once, via defer.
func (l *Lock) Release() error {
	return os.Remove(l.path)
}

func createLockFile(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(strconv.Itoa(os.Getpid()))
	return err
}

func lockIsStale(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return true // unreadable - safe to reclaim
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return true // corrupt - safe to reclaim
	}
	return !processAlive(pid)
}
