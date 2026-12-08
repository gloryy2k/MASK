package modes

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Profile lists which modules `mask run` stacks together (CONTRACTS §9:
// "mask run <pkg> --profile default-dynamic"). v0.1 ships exactly one real
// module (ssl-unpin, CLAUDE.md "module đầy đủ duy nhất") — root-hide/
// debugger-off are scripts stacked into ssl-unpin's own injection, not
// separate profile entries — but the type itself doesn't assume that, so a
// profile can grow a second module without a code change.
type Profile struct {
	SchemaVersion string   `yaml:"schema_version"`
	Profile       string   `yaml:"profile"`
	Modules       []string `yaml:"modules"`
}

// LoadProfile reads a profile YAML file (configs/profiles/<name>.yaml).
func LoadProfile(path string) (*Profile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("modes: read profile: %w", err)
	}
	var p Profile
	if err := yaml.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("modes: parse profile: %w", err)
	}
	if len(p.Modules) == 0 {
		return nil, fmt.Errorf("modes: profile %s lists no modules", path)
	}
	return &p, nil
}
