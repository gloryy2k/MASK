package tui

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTailAuditLogMissingFileIsNotError(t *testing.T) {
	lines, err := TailAuditLog(t.TempDir(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if lines != nil {
		t.Fatalf("want nil for a fresh project, got %v", lines)
	}
}

func TestTailAuditLogCapsToMostRecent(t *testing.T) {
	dir := t.TempDir()
	content := ""
	for i := 0; i < 5; i++ {
		content += `{"ts":"2026-12-08T00:00:0` + string(rune('0'+i)) + `Z","actor":"human","type":"step","i":1,"n":1,"name":"x","status":"ok"}` + "\n"
	}
	if err := os.WriteFile(filepath.Join(dir, "audit.log"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	lines, err := TailAuditLog(dir, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 3 {
		t.Fatalf("want 3 lines, got %d", len(lines))
	}
	if lines[2].TS != "2026-12-08T00:00:04Z" {
		t.Fatalf("want the 3 most recent (oldest-first), got last=%q", lines[2].TS)
	}
}

func TestLogLineSummaryKnownTypes(t *testing.T) {
	l := LogLine{Type: "action.done", Raw: map[string]any{"action": "setup", "status": "ok"}}
	if got := l.Summary(); got != "action.done setup status=ok" {
		t.Fatalf("summary: %q", got)
	}
}

func TestTailAuditLogSkipsCorruptLine(t *testing.T) {
	dir := t.TempDir()
	content := `{"ts":"t1","type":"step"}` + "\n" + "not json at all\n" + `{"ts":"t2","type":"step"}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "audit.log"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	lines, err := TailAuditLog(dir, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 2 {
		t.Fatalf("want 2 valid lines (corrupt one skipped), got %d: %+v", len(lines), lines)
	}
}
