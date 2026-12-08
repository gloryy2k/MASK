package modes

import (
	"encoding/json"
	"fmt"
	"os"
)

// Memory remembers which mode last worked for a given app build on a given
// device, so the next run tries that rung first instead of re-climbing the
// whole ladder (PLAN.md W5: "ladder + nhớ theo app"). Keyed by package +
// versionCode + device fingerprint, because an app update can change its
// pinning (PLAN.md Phần 1: "key nhớ theo app phải là package + versionCode +
// device-fingerprint — app update đổi pinning").
type Memory struct {
	path string
	data map[string]string
}

// Key builds a Memory lookup key. versionCode/fingerprint are strings so
// callers can pass "" when unknown without needing a sentinel int.
func Key(pkg, versionCode, fingerprint string) string {
	return pkg + "|" + versionCode + "|" + fingerprint
}

// LoadMemory reads path (a JSON object), or starts empty if it doesn't exist
// yet — a missing memory file is not an error, just "nothing remembered".
func LoadMemory(path string) (*Memory, error) {
	m := &Memory{path: path, data: map[string]string{}}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return m, nil
		}
		return nil, fmt.Errorf("modes: read memory: %w", err)
	}
	if err := json.Unmarshal(raw, &m.data); err != nil {
		return nil, fmt.Errorf("modes: parse memory: %w", err)
	}
	return m, nil
}

// Get returns the remembered mode id for key, if any.
func (m *Memory) Get(key string) (modeID string, ok bool) {
	modeID, ok = m.data[key]
	return
}

// Set remembers modeID for key and persists immediately (small file,
// infrequent writes — no batching needed).
func (m *Memory) Set(key, modeID string) error {
	m.data[key] = modeID
	raw, err := json.MarshalIndent(m.data, "", "  ")
	if err != nil {
		return fmt.Errorf("modes: encode memory: %w", err)
	}
	if err := os.WriteFile(m.path, raw, 0o644); err != nil {
		return fmt.Errorf("modes: write memory: %w", err)
	}
	return nil
}

// Reorder moves the remembered mode (if present in ladder) to the front, so
// the engine tries the last-known-good rung before climbing from scratch.
func Reorder(ladder []Mode, rememberedID string) []Mode {
	if rememberedID == "" {
		return ladder
	}
	for i, m := range ladder {
		if m.ID == rememberedID {
			out := make([]Mode, 0, len(ladder))
			out = append(out, m)
			out = append(out, ladder[:i]...)
			out = append(out, ladder[i+1:]...)
			return out
		}
	}
	return ladder
}
