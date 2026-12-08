package core

import (
	"path/filepath"
	"testing"
)

func TestProjectSaveLoadRoundtrip(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("USERPROFILE", tmp) // windows
	t.Setenv("HOME", tmp)        // posix (harmless on windows)

	dir, err := ProjectDir("acme-banking-2026")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(filepath.Dir(dir)) != "projects" {
		t.Fatalf("unexpected project dir: %s", dir)
	}

	p := &ProjectConfig{
		SchemaVersion: ProjectSchemaVersion,
		Name:          "acme-banking-2026",
		Target:        Target{Package: "com.acme.bank", VersionName: "4.2.1"},
		Scope: Scope{
			Mode:          ScopeSelfAttest,
			Authorized:    true,
			AllowPackages: []string{"com.acme.bank"},
			AllowDevices:  []string{"emulator-5554"},
		},
		Device: "emulator-5554",
	}
	if err := p.Save(dir); err != nil {
		t.Fatal(err)
	}

	loaded, loadedDir, err := LoadProject("acme-banking-2026")
	if err != nil {
		t.Fatal(err)
	}
	if loadedDir != dir {
		t.Fatalf("dir mismatch: %s != %s", loadedDir, dir)
	}
	if loaded.Target.Package != "com.acme.bank" || loaded.Scope.Mode != ScopeSelfAttest {
		t.Fatalf("roundtrip mismatch: %+v", loaded)
	}
	if len(loaded.Scope.AllowPackages) != 1 || loaded.Scope.AllowPackages[0] != "com.acme.bank" {
		t.Fatalf("allow_packages roundtrip mismatch: %+v", loaded.Scope.AllowPackages)
	}
}
