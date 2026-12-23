package core

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// ProjectSchemaVersion is the schema_version for project.yaml (CONTRACTS §3,
// §10 — versioned separately from the envelope/event schema).
const ProjectSchemaVersion = "0.1"

// ScopeMode selects enforcement (CONTRACTS §3). v0.1 is always self-attest;
// "enforced" is the v1.x gate condition before agent/MCP is turned on.
type ScopeMode string

const (
	ScopeSelfAttest ScopeMode = "self-attest"
	ScopeEnforced   ScopeMode = "enforced"
)

// Target is the app under test (CONTRACTS §3).
type Target struct {
	Package     string `yaml:"package" json:"package"`
	VersionName string `yaml:"version_name,omitempty" json:"version_name,omitempty"`
}

// Scope is the project's self-attested authorization (CONTRACTS §3).
type Scope struct {
	Mode          ScopeMode `yaml:"mode" json:"mode"`
	Authorized    bool      `yaml:"authorized" json:"authorized"`
	AllowPackages []string  `yaml:"allow_packages" json:"allow_packages"`
	AllowDevices  []string  `yaml:"allow_devices" json:"allow_devices"`
	Note          string    `yaml:"note,omitempty" json:"note,omitempty"`
	Expires       string    `yaml:"expires,omitempty" json:"expires,omitempty"`
}

// CheckPackage reports (allowed, needsConfirm, reason) for an app-scoped action
// (CONTRACTS §3). self-attest: never hard-denies, but demands explicit
// confirmation when the package is outside allow_packages. enforced (v1.x): denies.
func (s Scope) CheckPackage(pkg string) (allowed, needsConfirm bool, reason string) {
	if containsStr(s.AllowPackages, pkg) {
		return true, false, ""
	}
	if s.Mode == ScopeEnforced {
		return false, false, "pkg ngoai allow_packages (enforced)"
	}
	return true, true, "pkg ngoai allow_packages"
}

// CheckDevice reports (allowed, needsConfirm, reason) against allow_devices.
// Device-scoped actions are ALSO always gated regardless of this result (§3, §6).
func (s Scope) CheckDevice(serial string) (allowed, needsConfirm bool, reason string) {
	if containsStr(s.AllowDevices, serial) {
		return true, false, ""
	}
	if s.Mode == ScopeEnforced {
		return false, false, "device ngoai allow_devices (enforced)"
	}
	return true, true, "device ngoai allow_devices"
}

func containsStr(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// SetupState remembers what the last successful/partial `mask setup` did
// device-wide, so `mask teardown` knows exactly what to revert (CONTRACTS §9).
type SetupState struct {
	CertHash       string `yaml:"cert_hash,omitempty" json:"cert_hash,omitempty"`
	CertRemotePath string `yaml:"cert_remote_path,omitempty" json:"cert_remote_path,omitempty"`
	ProxyAddr      string `yaml:"proxy_addr,omitempty" json:"proxy_addr,omitempty"`
	FridaPort      int    `yaml:"frida_port,omitempty" json:"frida_port,omitempty"`
}

// ProjectConfig is project.yaml (CONTRACTS §3).
type ProjectConfig struct {
	SchemaVersion string     `yaml:"schema_version" json:"schema_version"`
	Name          string     `yaml:"name" json:"name"`
	Target        Target     `yaml:"target" json:"target"`
	Scope         Scope      `yaml:"scope" json:"scope"`
	Device        string     `yaml:"device,omitempty" json:"device,omitempty"`
	Profile       string     `yaml:"profile,omitempty" json:"profile,omitempty"`
	LastSetup     SetupState `yaml:"last_setup,omitempty" json:"last_setup,omitempty"`
}

// ProjectsRoot is ~/.mask/projects.
func ProjectsRoot() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".mask", "projects"), nil
}

// ProjectDir is ~/.mask/projects/<name>.
func ProjectDir(name string) (string, error) {
	root, err := ProjectsRoot()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, name), nil
}

// Save writes project.yaml under dir, creating dir if needed. Takes the
// project's Lock for the write so a one-shot CLI command and a long-lived
// `mask serve` (or two CLI invocations) can never interleave two writes.
func (p *ProjectConfig) Save(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	lock, err := AcquireLock(filepath.Join(dir, ".lock"))
	if err != nil {
		return err
	}
	defer lock.Release()
	b, err := yaml.Marshal(p)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "project.yaml"), b, 0o644)
}

// LoadProject reads ~/.mask/projects/<name>/project.yaml.
func LoadProject(name string) (*ProjectConfig, string, error) {
	dir, err := ProjectDir(name)
	if err != nil {
		return nil, "", err
	}
	path := filepath.Join(dir, "project.yaml")
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, dir, fmt.Errorf("read project.yaml: %w", err)
	}
	var p ProjectConfig
	if err := yaml.Unmarshal(b, &p); err != nil {
		return nil, dir, fmt.Errorf("parse project.yaml: %w", err)
	}
	return &p, dir, nil
}
