package main

import (
	"path/filepath"
	"testing"

	"github.com/glory/mask/internal/core"
)

// TestRequireNoLiveDaemonBlocksWhileServeLockHeld is the Phase 5 "concurrent
// human-CLI + agent-MCP" gap test: `mask serve` holds serve.lock for its
// whole life (cmd/mask/serve.go), so a one-shot gated command (setup/run/
// mode/teardown) sharing the same project dir must refuse up front rather
// than building a second, independent Gate that could run a destructive
// capability at the same time as the daemon's own Gate.
func TestRequireNoLiveDaemonBlocksWhileServeLockHeld(t *testing.T) {
	dir := t.TempDir()
	daemonLock, err := core.AcquireLock(filepath.Join(dir, "serve.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer daemonLock.Release()

	if _, err := requireNoLiveDaemon("teardown", dir); err == nil {
		t.Fatal("want an error while serve.lock is held by another process")
	} else if ee, ok := err.(*exitErr); !ok || ee.code != core.ExitGeneral {
		t.Fatalf("want *exitErr(ExitGeneral), got %v", err)
	}
}

func TestRequireNoLiveDaemonSucceedsWithoutARunningDaemon(t *testing.T) {
	dir := t.TempDir()
	lock, err := requireNoLiveDaemon("teardown", dir)
	if err != nil {
		t.Fatalf("want no error without a running daemon, got %v", err)
	}
	lock.Release()
}

// TestTeardownRefusesWhileServeLockHeld proves the wiring end-to-end for one
// real gated command: with a live daemon's serve.lock held, `mask teardown`
// must bail before it ever touches the device, instead of racing the
// daemon's own Gate on the same destructive capability.
func TestTeardownRefusesWhileServeLockHeld(t *testing.T) {
	dir := setupProjectFixture(t)
	oldProject, oldJSON := flagProject, flagJSON
	flagProject, flagJSON = "t1", true
	defer func() { flagProject, flagJSON = oldProject, oldJSON }()

	daemonLock, err := core.AcquireLock(filepath.Join(dir, "serve.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer daemonLock.Release()

	fake := emulatorFake()
	_, err = captureStdout(t, func() error {
		return runTeardown(fake, teardownOpts{revertCert: true, approve: true})
	})
	ee, ok := err.(*exitErr)
	if !ok || ee.code != core.ExitGeneral {
		t.Fatalf("want *exitErr(ExitGeneral), got %v", err)
	}
	if len(fake.Calls) != 0 {
		t.Fatalf("must not touch the device while a daemon holds serve.lock, got calls: %v", fake.Calls)
	}
}
