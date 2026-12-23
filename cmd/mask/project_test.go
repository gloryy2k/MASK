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
