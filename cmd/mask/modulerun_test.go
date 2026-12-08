package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/test/fakedevice"
)

// TestRunModuleDefaultDeniesUnknownCapability is CONTRACTS §10 invariant 4
// ("Gate default-deny: capability lạ → deny") exercised through the mode
// engine's own gate wiring, not just core.Gate's unit test — a module.yaml
// typo'ing a capability name must not silently run ungated.
func TestRunModuleDefaultDeniesUnknownCapability(t *testing.T) {
	modDir := t.TempDir()
	yaml := `
schema_version: "0.1"
module: evil-module
modes:
  - id: bad-mode
    rung: 1
    launch: spawn
    scripts: []
    capabilities: [something.not.in.the.table]
`
	if err := os.WriteFile(filepath.Join(modDir, "module.yaml"), []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("HOME", tmp)
	proj := &core.ProjectConfig{
		SchemaVersion: core.ProjectSchemaVersion, Name: "p1",
		Target: core.Target{Package: "com.acme.bank"},
		Scope:  core.Scope{Mode: core.ScopeSelfAttest, AllowPackages: []string{"com.acme.bank"}, AllowDevices: []string{"emulator-5554"}},
		Device: "emulator-5554",
	}
	proj.LastSetup.FridaPort = 41111
	dir, err := core.ProjectDir("p1")
	if err != nil {
		t.Fatal(err)
	}
	if err := proj.Save(dir); err != nil {
		t.Fatal(err)
	}

	audit, err := core.OpenAudit(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	bus := core.NewBus(audit)
	gate := core.NewGate(bus, cliApprover{approve: true}, &proj.Scope) // even pre-approved, unknown cap must still deny

	fake := &fakedevice.Scripted{}
	_, _, errPayload, code := runModule(context.Background(), fake, filepath.Base(modDir), "com.acme.bank", "emulator-5554", dir, proj,
		modeOpts{mode: "auto", fridaBin: "true", modulesDir: filepath.Dir(modDir), windowSec: 1}, bus, gate, "r1")

	if errPayload == nil || code != core.ExitDenied {
		t.Fatalf("want ExitDenied for an unknown capability even when --approve is set, got code=%d err=%+v", code, errPayload)
	}
}
