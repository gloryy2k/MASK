package core

import (
	"testing"

	"github.com/glory/mask/internal/mastg"
)

func TestAppendFindingsMergesBySameID(t *testing.T) {
	dir := t.TempDir()
	f1, _ := mastg.NewFinding("MASTG-TEST-0242", "f-0001", "fail", "medium", "agent")
	if err := AppendFindings(dir, []mastg.Finding{f1}); err != nil {
		t.Fatal(err)
	}
	f2, _ := mastg.NewFinding("MASTG-TEST-0244", "f-0002", "fail", "high", "agent")
	if err := AppendFindings(dir, []mastg.Finding{f2}); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadFindings(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 2 {
		t.Fatalf("want 2 findings, got %d: %+v", len(loaded), loaded)
	}

	// Re-running the f-0001 check with a different status must update it in
	// place, not duplicate it.
	f1Updated, _ := mastg.NewFinding("MASTG-TEST-0242", "f-0001", "pass", "medium", "agent")
	if err := AppendFindings(dir, []mastg.Finding{f1Updated}); err != nil {
		t.Fatal(err)
	}
	loaded, err = LoadFindings(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 2 {
		t.Fatalf("want still 2 findings after update, got %d: %+v", len(loaded), loaded)
	}
	if loaded[0].ID != "f-0001" || loaded[0].Status != "pass" {
		t.Fatalf("f-0001 should be updated in place: %+v", loaded[0])
	}
}

func TestLoadFindingsMissingFileIsNotError(t *testing.T) {
	dir := t.TempDir()
	loaded, err := LoadFindings(dir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded != nil {
		t.Fatalf("want nil for a fresh project, got %v", loaded)
	}
}
