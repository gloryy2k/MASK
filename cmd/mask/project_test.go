package main

import (
	"encoding/json"
	"testing"

	"github.com/glory/mask/internal/core"
)

func TestProjectListShowsCreatedProjects(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("HOME", tmp)
	oldJSON := flagJSON
	flagJSON = true
	defer func() { flagJSON = oldJSON }()

	for _, name := range []string{"alpha", "beta"} {
		proj := &core.ProjectConfig{
			SchemaVersion: core.ProjectSchemaVersion, Name: name,
			Target: core.Target{Package: "com.acme." + name},
			Scope:  core.Scope{Mode: core.ScopeSelfAttest},
			Device: "emulator-5554",
		}
		dir, err := core.ProjectDir(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := proj.Save(dir); err != nil {
			t.Fatal(err)
		}
	}

	out, err := captureStdout(t, runProjectList)
	if err != nil {
		t.Fatal(err)
	}
	var env core.Envelope
	if jerr := json.Unmarshal([]byte(out), &env); jerr != nil {
		t.Fatalf("not json: %v\n%s", jerr, out)
	}
	data, _ := json.Marshal(env.Data)
	var parsed struct {
		Projects []projectSummary `json:"projects"`
	}
	if jerr := json.Unmarshal(data, &parsed); jerr != nil {
		t.Fatal(jerr)
	}
	if len(parsed.Projects) != 2 {
		t.Fatalf("want 2 projects, got %+v", parsed.Projects)
	}
}

func projectFixture(t *testing.T, name string) {
	t.Helper()
	proj := &core.ProjectConfig{
		SchemaVersion: core.ProjectSchemaVersion, Name: name,
		Target: core.Target{Package: "com.acme.bank"},
		Scope:  core.Scope{Mode: core.ScopeSelfAttest, AllowPackages: []string{"com.acme.bank"}, AllowDevices: []string{"emulator-5554"}},
		Device: "emulator-5554",
	}
	dir, err := core.ProjectDir(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := proj.Save(dir); err != nil {
		t.Fatal(err)
	}
}

func TestProjectAllowDeviceAppendsAndPersists(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("HOME", tmp)
	oldProject, oldJSON := flagProject, flagJSON
	flagProject, flagJSON = "p1", true
	defer func() { flagProject, flagJSON = oldProject, oldJSON }()
	projectFixture(t, "p1")

	if _, err := captureStdout(t, func() error { return runProjectAllow("allow_devices", "emulator-9999") }); err != nil {
		t.Fatal(err)
	}
	proj, _, err := core.LoadProject("p1")
	if err != nil {
		t.Fatal(err)
	}
	if len(proj.Scope.AllowDevices) != 2 || proj.Scope.AllowDevices[1] != "emulator-9999" {
		t.Fatalf("want emulator-9999 appended, got %v", proj.Scope.AllowDevices)
	}
}

func TestProjectAllowDeviceIsIdempotent(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("HOME", tmp)
	oldProject, oldJSON := flagProject, flagJSON
	flagProject, flagJSON = "p1", true
	defer func() { flagProject, flagJSON = oldProject, oldJSON }()
	projectFixture(t, "p1")

	for i := 0; i < 2; i++ {
		if _, err := captureStdout(t, func() error { return runProjectAllow("allow_devices", "emulator-5554") }); err != nil {
			t.Fatal(err)
		}
	}
	proj, _, err := core.LoadProject("p1")
	if err != nil {
		t.Fatal(err)
	}
	if len(proj.Scope.AllowDevices) != 1 {
		t.Fatalf("want no duplicate, got %v", proj.Scope.AllowDevices)
	}
}

func TestProjectSetScopeModeToEnforcedPersists(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("HOME", tmp)
	oldProject, oldJSON := flagProject, flagJSON
	flagProject, flagJSON = "p1", true
	defer func() { flagProject, flagJSON = oldProject, oldJSON }()
	projectFixture(t, "p1")

	if _, err := captureStdout(t, func() error { return runProjectSetScopeMode("enforced") }); err != nil {
		t.Fatal(err)
	}
	proj, _, err := core.LoadProject("p1")
	if err != nil {
		t.Fatal(err)
	}
	if proj.Scope.Mode != core.ScopeEnforced {
		t.Fatalf("want mode=enforced, got %v", proj.Scope.Mode)
	}
}

func TestProjectSetScopeModeRejectsBadValue(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("HOME", tmp)
	oldProject, oldJSON := flagProject, flagJSON
	flagProject, flagJSON = "p1", true
	defer func() { flagProject, flagJSON = oldProject, oldJSON }()
	projectFixture(t, "p1")

	_, err := captureStdout(t, func() error { return runProjectSetScopeMode("yolo") })
	ee, ok := err.(*exitErr)
	if !ok || ee.code != core.ExitUsage {
		t.Fatalf("want exit %d for bad mode, got %v", core.ExitUsage, err)
	}
}

func TestProjectShowMissingProjectErrors(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("HOME", tmp)
	oldProject, oldJSON := flagProject, flagJSON
	flagProject, flagJSON = "does-not-exist", true
	defer func() { flagProject, flagJSON = oldProject, oldJSON }()

	_, err := captureStdout(t, runProjectShow)
	ee, ok := err.(*exitErr)
	if !ok || ee.code != core.ExitUsage {
		t.Fatalf("want exit %d, got %v", core.ExitUsage, err)
	}
}

func TestProjectListEmptyIsNotError(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("HOME", tmp)
	oldJSON := flagJSON
	flagJSON = true
	defer func() { flagJSON = oldJSON }()

	out, err := captureStdout(t, runProjectList)
	if err != nil {
		t.Fatal(err)
	}
	var env core.Envelope
	if jerr := json.Unmarshal([]byte(out), &env); jerr != nil {
		t.Fatalf("not json: %v\n%s", jerr, out)
	}
	if !env.OK {
		t.Fatalf("no projects yet should still be ok=true, got %+v", env)
	}
}
