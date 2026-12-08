package modes

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadProfile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "default-dynamic.yaml")
	yaml := "schema_version: \"0.1\"\nprofile: default-dynamic\nmodules: [ssl-unpin]\n"
	if err := os.WriteFile(path, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if p.Profile != "default-dynamic" || len(p.Modules) != 1 || p.Modules[0] != "ssl-unpin" {
		t.Fatalf("got %+v", p)
	}
}

func TestLoadProfileRejectsEmptyModules(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.yaml")
	if err := os.WriteFile(path, []byte("profile: empty\nmodules: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadProfile(path); err == nil {
		t.Fatal("want error for a profile with no modules")
	}
}

func TestLoadProfileRealDefaultDynamic(t *testing.T) {
	p, err := LoadProfile(filepath.Join("..", "..", "configs", "profiles", "default-dynamic.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Modules) != 1 || p.Modules[0] != "ssl-unpin" {
		t.Fatalf("got %+v", p)
	}
}
