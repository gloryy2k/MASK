package tui

import (
	"github.com/glory/mask/internal/device"
	"github.com/glory/mask/internal/mastg"
)

type devicesLoadedMsg struct {
	devices []device.Capability
	err     error
}

type logLoadedMsg struct {
	lines []LogLine
	err   error
}

type findingsLoadedMsg struct {
	findings []mastg.Finding
	err      error
}

// tickMsg drives the periodic auto-refresh of log/findings (CONTRACTS: TUI
// should reflect audit NDJSON as it's written by another process/run).
type tickMsg struct{}
