package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/glory/mask/internal/actions"
	"github.com/glory/mask/internal/core"
)

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	runErr := fn()
	w.Close()
	os.Stdout = old
	out, _ := io.ReadAll(r)
	return string(out), runErr
}

func TestInitCreatesProjectAndAudit(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("HOME", tmp)

	flagJSON = true
	defer func() { flagJSON = false }()

	out, err := captureStdout(t, func() error {
		return runInit("acme-banking-2026", "com.acme.bank", "emulator-5554")
	})
	if err != nil {
		t.Fatalf("init failed: %v, out=%s", err, out)
	}
	var env core.Envelope
	if jerr := json.Unmarshal([]byte(out), &env); jerr != nil {
		t.Fatalf("init output not a json envelope: %v\n%s", jerr, out)
	}
	if !env.OK || env.Command != "init" || env.SchemaVersion != core.SchemaVersion {
		t.Fatalf("unexpected envelope: %+v", env)
	}

	dir, _ := core.ProjectDir("acme-banking-2026")
	if _, statErr := os.Stat(filepath.Join(dir, "project.yaml")); statErr != nil {
		t.Fatalf("project.yaml not written: %v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "audit.log")); statErr != nil {
		t.Fatalf("audit.log not written (audit NDJSON must always be on): %v", statErr)
	}

	// Re-init on the same name must fail with exit code 2 (usage), not silently overwrite.
	out2, err2 := captureStdout(t, func() error {
		return runInit("acme-banking-2026", "com.acme.bank", "emulator-5554")
	})
	ee2, ok := err2.(*exitErr)
	if !ok || err2 == nil {
		t.Fatalf("expected *exitErr re-initing an existing project, got %v, out=%s", err2, out2)
	}
	if ee2.code != core.ExitUsage {
		t.Fatalf("want exit %d, got %d", core.ExitUsage, ee2.code)
	}
}

func TestInitRequiresDevice(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("HOME", tmp)
	flagJSON = true
	defer func() { flagJSON = false }()

	_, err := captureStdout(t, func() error {
		return runInit("no-device-project", "com.acme.bank", "")
	})
	ee, ok := err.(*exitErr)
	if !ok || ee.code != core.ExitUsage {
		t.Fatalf("want exit %d for missing --device, got %v", core.ExitUsage, err)
	}
}

func TestDoctorReturnsEnvelopeWithDeps(t *testing.T) {
	flagJSON = true
	defer func() { flagJSON = false }()

	out, err := captureStdout(t, func() error {
		return runDoctor()
	})
	if err != nil {
		if _, ok := err.(*exitErr); !ok {
			t.Fatalf("unexpected error type: %v", err)
		}
	}
	var env core.Envelope
	if jerr := json.Unmarshal([]byte(out), &env); jerr != nil {
		t.Fatalf("doctor output not a json envelope: %v\n%s", jerr, out)
	}
	if env.Command != "doctor" {
		t.Fatalf("unexpected envelope: %+v", env)
	}
	data, ok := env.Data.(map[string]any)
	if !ok {
		t.Fatalf("data not a map: %T", env.Data)
	}
	deps, ok := data["deps"].([]any)
	wantEnv, _ := actions.Doctor()
	wantData, _ := wantEnv.Data.(map[string]any)
	wantDeps, _ := wantData["deps"].([]actions.DepResult)
	if !ok || len(deps) != len(wantDeps) {
		t.Fatalf("want %d deps, got %v", len(wantDeps), data["deps"])
	}
}
