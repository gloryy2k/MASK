package tui

import (
	"github.com/glory/mask/internal/core"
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

// planLoadedMsg carries the result of a quick `mask <sub> --plan --json`
// subprocess call, run to preview an Action's real steps before launching it.
type planLoadedMsg struct {
	plan *core.Plan
	err  error
}

// actionDoneMsg fires once the Action's real tea.ExecProcess child exits.
type actionDoneMsg struct {
	sub string
	err error
}

// busEventMsg carries the next event off an attached daemon's live Bus
// (Approvals tab only - see watchBus).
type busEventMsg struct{ ev core.Event }
