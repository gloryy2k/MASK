package core

import (
	"io"
	"os"
	"path/filepath"
)

// OpenAudit opens (creating dirs as needed) the always-on append-only NDJSON
// audit log at <projectDir>/audit.log. Per CLAUDE.md, audit NDJSON is always
// on — callers must not make this conditional on --json/--json-lines.
func OpenAudit(projectDir string) (*os.File, error) {
	if err := os.MkdirAll(projectDir, 0o755); err != nil {
		return nil, err
	}
	return os.OpenFile(filepath.Join(projectDir, "audit.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
}

// AuditWriter builds the Bus's audit sink: always the audit file, plus stderr
// when extra is non-nil (e.g. --json-lines asks for NDJSON on stderr too).
func AuditWriter(auditFile *os.File, extra io.Writer) io.Writer {
	if extra == nil {
		return auditFile
	}
	return io.MultiWriter(auditFile, extra)
}
