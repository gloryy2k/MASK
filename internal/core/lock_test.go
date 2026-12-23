package core

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestAcquireLockThenSecondAcquireFails(t *testing.T) {
	dir := t.TempDir()
	l1, err := AcquireLock(filepath.Join(dir, ".lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l1.Release()

	if _, err := AcquireLock(filepath.Join(dir, ".lock")); err != ErrLocked {
		t.Fatalf("want ErrLocked while first lock is held, got %v", err)
	}
}

func TestReleaseThenReacquireSucceeds(t *testing.T) {
	dir := t.TempDir()
	l1, err := AcquireLock(filepath.Join(dir, ".lock"))
	if err != nil {
		t.Fatal(err)
	}
	if err := l1.Release(); err != nil {
		t.Fatal(err)
	}
	l2, err := AcquireLock(filepath.Join(dir, ".lock"))
	if err != nil {
		t.Fatalf("want to reacquire after release, got %v", err)
	}
	l2.Release()
}

// TestDifferentPathsAreIndependentLocks: `mask serve`'s whole-lifetime lock
// and ProjectConfig.Save's short per-write lock must be able to coexist in
// the same project dir without the daemon self-deadlocking on its own Save.
func TestDifferentPathsAreIndependentLocks(t *testing.T) {
	dir := t.TempDir()
	serveLock, err := AcquireLock(filepath.Join(dir, "serve.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer serveLock.Release()

	saveLock, err := AcquireLock(filepath.Join(dir, ".lock"))
	if err != nil {
		t.Fatalf("a different lock path must not be blocked by serve.lock, got %v", err)
	}
	saveLock.Release()
}

// TestStaleLockFromDeadPIDIsReclaimed: a lock file left behind by a process
// that no longer exists (crash, not a clean Release) must not wedge the
// project forever.
func TestStaleLockFromDeadPIDIsReclaimed(t *testing.T) {
	dir := t.TempDir()
	deadPID := findUnusedPID(t)
	if err := os.WriteFile(filepath.Join(dir, ".lock"), []byte(strconv.Itoa(deadPID)), 0o644); err != nil {
		t.Fatal(err)
	}
	l, err := AcquireLock(filepath.Join(dir, ".lock"))
	if err != nil {
		t.Fatalf("want stale lock reclaimed, got %v", err)
	}
	l.Release()
}

// findUnusedPID hunts for a PID that is almost certainly not a running
// process, for the stale-lock test above.
func findUnusedPID(t *testing.T) int {
	t.Helper()
	for pid := 999999; pid > 999900; pid-- {
		if !processAlive(pid) {
			return pid
		}
	}
	t.Fatal("could not find an unused pid to simulate a crashed process")
	return 0
}
