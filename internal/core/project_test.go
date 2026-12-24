package core

import (
	"path/filepath"
	"sync"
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

// TestProjectConfigConcurrentSetLastSetupIsRace-free: mask serve can run more
// than one gated action (mask_setup from an agent, mask_teardown from a
// human) against the same *ProjectConfig at once - each used to write
// LastSetup fields and call Save directly with no lock, which go test -race
// must catch if it regresses. SetLastSetup/LastSetupSnapshot/SaveLocked are
// the fix; this just has to survive -race and leave a loadable project.yaml.
func TestProjectConfigConcurrentSetLastSetupIsRaceFree(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("HOME", tmp)
	dir, err := ProjectDir("concurrent-setup")
	if err != nil {
		t.Fatal(err)
	}
	p := &ProjectConfig{SchemaVersion: ProjectSchemaVersion, Name: "concurrent-setup"}

	const n = 20
	var wg sync.WaitGroup
	wg.Add(n * 2)
	for i := 0; i < n; i++ {
		port := i + 1
		go func() {
			defer wg.Done()
			_ = p.SetLastSetup(dir, func(s *SetupState) { s.FridaPort = port })
		}()
		go func() {
			defer wg.Done()
			_ = p.LastSetupSnapshot()
		}()
	}
	wg.Wait()

	if _, _, err := LoadProject("concurrent-setup"); err != nil {
		t.Fatalf("project.yaml left in an unloadable state: %v", err)
	}
}
