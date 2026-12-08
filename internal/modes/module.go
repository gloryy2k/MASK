// Package modes implements the mode engine (CONTRACTS.md §5/§9): loading a
// module's manifest, picking a feasible ladder rung for the probed device,
// and building the exact frida argv for a mode. v0.1 ships one real mode
// (ssl-unpin's frida-multi, CLAUDE.md "module đầy đủ duy nhất"); the ladder
// itself supports more rungs without code changes once module.yaml grows one.
package modes

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"gopkg.in/yaml.v3"
)

// ScriptRef is one vendored JS file a mode loads, hash-pinned (CLAUDE.md:
// "vendor + ghim sha256 vào repo, KHÔNG auto-fetch Codeshare lúc runtime").
type ScriptRef struct {
	Path   string `yaml:"path"`
	SHA256 string `yaml:"sha256"`
}

// Mode is one ladder rung (CONTRACTS §5).
type Mode struct {
	ID           string      `yaml:"id"`
	Rung         int         `yaml:"rung"`
	Needs        []string    `yaml:"needs"`
	Launch       string      `yaml:"launch"` // "spawn" | "attach"
	Stealth      string      `yaml:"stealth"`
	Scripts      []ScriptRef `yaml:"scripts"`
	Capabilities []string    `yaml:"capabilities"`
	Optional     bool        `yaml:"optional"`
}

// Requires is the module-level, informational requirement summary
// (CONTRACTS §5 example); per-mode feasibility is decided by Needs instead.
type Requires struct {
	Frida string `yaml:"frida"`
	Root  string `yaml:"root"`
}

// Module is a parsed module.yaml (CONTRACTS §5).
type Module struct {
	SchemaVersion string   `yaml:"schema_version"`
	Module        string   `yaml:"module"`
	Summary       string   `yaml:"summary"`
	MASTG         []string `yaml:"mastg"`
	MASVS         string   `yaml:"masvs"`
	Frameworks    []string `yaml:"frameworks"`
	Requires      Requires `yaml:"requires"`
	Verify        string   `yaml:"verify"`
	Modes         []Mode   `yaml:"modes"`

	dir string // directory module.yaml was loaded from, for resolving script paths
}

// Dir is the module's own directory (scripts are resolved relative to it).
func (m *Module) Dir() string { return m.dir }

// LoadModule reads dir/module.yaml and sorts its modes by ascending rung
// (CONTRACTS §5: "xếp theo thang leo dần").
func LoadModule(dir string) (*Module, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "module.yaml"))
	if err != nil {
		return nil, fmt.Errorf("modes: read module.yaml: %w", err)
	}
	var m Module
	if err := yaml.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("modes: parse module.yaml: %w", err)
	}
	m.dir = dir
	sort.SliceStable(m.Modes, func(i, j int) bool { return m.Modes[i].Rung < m.Modes[j].Rung })
	return &m, nil
}

// VerifyScripts hashes every script a mode declares and compares it against
// the pinned sha256, refusing to run anything that doesn't match exactly
// (CLAUDE.md: "ghim hash, verify trước khi inject"). Checks every mode, not
// just one, so a tampered file is caught regardless of which rung runs first.
func (m *Module) VerifyScripts() error {
	for _, mode := range m.Modes {
		for _, s := range mode.Scripts {
			full := filepath.Join(m.dir, s.Path)
			data, err := os.ReadFile(full)
			if err != nil {
				return fmt.Errorf("modes: mode %s: read %s: %w", mode.ID, s.Path, err)
			}
			sum := sha256.Sum256(data)
			got := hex.EncodeToString(sum[:])
			if got != s.SHA256 {
				return fmt.Errorf("modes: mode %s: %s sha256 mismatch: want %s, got %s (file modified or wrong vendor drop?)",
					mode.ID, s.Path, s.SHA256, got)
			}
		}
	}
	return nil
}

// ScriptPaths returns the mode's scripts as absolute paths, in load order.
func (m *Module) ScriptPaths(mode Mode) []string {
	paths := make([]string, len(mode.Scripts))
	for i, s := range mode.Scripts {
		paths[i] = filepath.Join(m.dir, s.Path)
	}
	return paths
}
