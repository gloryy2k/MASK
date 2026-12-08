package tui

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// LogLine is one parsed NDJSON audit event (CONTRACTS §2). Kept as a generic
// map rather than core.Event: the audit file is flat JSON per-type (no
// nested "fields" key), and the TUI only ever needs a handful of fields for
// display, not the full typed struct.
type LogLine struct {
	TS    string
	Actor string
	Type  string
	Raw   map[string]any
}

// Summary renders a one-line, type-aware description (CONTRACTS §2 event list).
func (l LogLine) Summary() string {
	switch l.Type {
	case "action.started":
		return fmt.Sprintf("action.started %v target=%v", l.Raw["action"], l.Raw["target"])
	case "action.done":
		return fmt.Sprintf("action.done %v status=%v", l.Raw["action"], l.Raw["status"])
	case "step":
		return fmt.Sprintf("step %v/%v %v [%v]", l.Raw["i"], l.Raw["n"], l.Raw["name"], l.Raw["status"])
	case "approval.requested":
		return fmt.Sprintf("approval.requested %v %v", l.Raw["title"], l.Raw["capabilities"])
	case "approval.resolved":
		return fmt.Sprintf("approval.resolved %v by=%v", l.Raw["decision"], l.Raw["by"])
	case "scope.violation":
		return fmt.Sprintf("scope.violation requested=%v allow=%v enforced=%v", l.Raw["requested"], l.Raw["allow"], l.Raw["enforced"])
	case "error":
		return fmt.Sprintf("error[%v] %v", l.Raw["code"], l.Raw["msg"])
	default:
		return l.Type
	}
}

// TailAuditLog reads <project>/audit.log and returns at most max of its most
// recent lines, oldest first. A missing file (fresh project) is not an error.
func TailAuditLog(dir string, max int) ([]LogLine, error) {
	f, err := os.Open(filepath.Join(dir, "audit.log"))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var all []LogLine
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var raw map[string]any
		if err := json.Unmarshal(sc.Bytes(), &raw); err != nil {
			continue // a half-written last line shouldn't break the whole tail
		}
		ll := LogLine{Raw: raw}
		if s, ok := raw["ts"].(string); ok {
			ll.TS = s
		}
		if s, ok := raw["actor"].(string); ok {
			ll.Actor = s
		}
		if s, ok := raw["type"].(string); ok {
			ll.Type = s
		}
		all = append(all, ll)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if max > 0 && len(all) > max {
		all = all[len(all)-max:]
	}
	return all, nil
}
