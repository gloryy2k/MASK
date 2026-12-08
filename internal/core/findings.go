package core

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/glory/mask/internal/mastg"
)

func findingsPath(dir string) string { return filepath.Join(dir, "findings.json") }

// LoadFindings reads <project>/findings.json (CONTRACTS §8); a missing file
// is not an error — a fresh project simply has none yet.
func LoadFindings(dir string) ([]mastg.Finding, error) {
	b, err := os.ReadFile(findingsPath(dir))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var findings []mastg.Finding
	if err := json.Unmarshal(b, &findings); err != nil {
		return nil, err
	}
	return findings, nil
}

// SaveFindings overwrites findings.json with exactly this list.
func SaveFindings(dir string, findings []mastg.Finding) error {
	b, err := json.MarshalIndent(findings, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(findingsPath(dir), b, 0o644)
}

// AppendFindings merges newFindings into findings.json, replacing any
// existing entry with the same ID (re-running a module/scan updates its own
// findings in place instead of duplicating them) and keeping first-seen order.
func AppendFindings(dir string, newFindings []mastg.Finding) error {
	existing, err := LoadFindings(dir)
	if err != nil {
		return err
	}
	byID := make(map[string]mastg.Finding, len(existing)+len(newFindings))
	var order []string
	for _, f := range existing {
		byID[f.ID] = f
		order = append(order, f.ID)
	}
	for _, f := range newFindings {
		if _, exists := byID[f.ID]; !exists {
			order = append(order, f.ID)
		}
		byID[f.ID] = f
	}
	merged := make([]mastg.Finding, 0, len(order))
	for _, id := range order {
		merged = append(merged, byID[id])
	}
	return SaveFindings(dir, merged)
}
