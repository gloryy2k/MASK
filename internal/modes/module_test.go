package modes

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadModuleSortsByRung(t *testing.T) {
	dir := t.TempDir()
	yaml := `
schema_version: "0.1"
module: test-module
modes:
  - id: b
    rung: 2
    scripts: []
  - id: a
    rung: 1
    scripts: []
`
	if err := os.WriteFile(filepath.Join(dir, "module.yaml"), []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := LoadModule(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Modes) != 2 || m.Modes[0].ID != "a" || m.Modes[1].ID != "b" {
		t.Fatalf("want modes sorted [a,b] by rung, got %+v", m.Modes)
	}
}

func TestVerifyScriptsRealVendoredModule(t *testing.T) {
	m, err := LoadModule(filepath.Join("..", "..", "modules", "ssl-unpin"))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.VerifyScripts(); err != nil {
		t.Fatalf("vendored ssl-unpin scripts should match their pinned hashes: %v", err)
	}
}

func TestVerifyScriptsDetectsTamper(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "script.js"), []byte("console.log('original')"), 0o644); err != nil {
		t.Fatal(err)
	}
	yaml := `
schema_version: "0.1"
module: test-module
modes:
  - id: a
    rung: 1
    scripts:
      - path: script.js
        sha256: "0000000000000000000000000000000000000000000000000000000000000000"
`
	if err := os.WriteFile(filepath.Join(dir, "module.yaml"), []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := LoadModule(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.VerifyScripts(); err == nil {
		t.Fatal("want error on sha256 mismatch, got nil")
	}
}
