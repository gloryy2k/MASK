package actions

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/test/fakedevice"
)

// TestTeardownPersistFailureIsNotReportedClean is the ponytail-audit finding-4
// regression: a failed project.yaml write must not be reported as a clean
// teardown, or a later `mask setup`/`teardown` would trust a project.yaml
// that no longer matches the device it just reverted.
func TestTeardownPersistFailureIsNotReportedClean(t *testing.T) {
	tmp := t.TempDir()
	// dir exists as a *file*, not a directory, so Save's os.MkdirAll(dir, ...)
	// always fails - deterministic, no real permission tricks needed.
	dir := filepath.Join(tmp, "project-dir-blocked")
	if err := os.WriteFile(dir, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	proj := &core.ProjectConfig{SchemaVersion: core.ProjectSchemaVersion, Name: "t1"}
	bus := core.NewBus(io.Discard)
	gate := core.NewGate(bus, nil, nil)
	ex := &fakedevice.Fake{}

	env, code := Teardown(context.Background(), ex, TeardownOpts{}, core.ActorHuman, proj, dir, "emulator-5554", bus, gate)

	if code != core.ExitPartial {
		t.Fatalf("want exit %d (partial), got %d", core.ExitPartial, code)
	}
	data, ok := env.Data.(map[string]any)
	if !ok {
		t.Fatalf("data not a map: %#v", env.Data)
	}
	if clean, _ := data["clean"].(bool); clean {
		t.Fatalf("clean must be false when project.yaml could not be saved: %+v", data)
	}
	if _, ok := data["persist_error"]; !ok {
		t.Fatalf("data should explain the persist failure: %+v", data)
	}
	if !env.OK {
		t.Fatalf("a save failure alone should not fail the whole envelope (device side already reverted): %+v", env)
	}
}
