package tui

import (
	"time"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
)

// Update is a pure function of (Model, Msg) → (Model, Cmd): all I/O happens
// in the Cmds returned by commands.go, never here (tui-design skill).
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil

	case tea.KeyMsg:
		return m.handleKey(msg)

	case devicesLoadedMsg:
		m.loadingDev = false
		if msg.err != nil {
			m.devicesErr = msg.err.Error()
			m.devices = nil
		} else {
			m.devicesErr = ""
			m.devices = msg.devices
		}
		return m, nil

	case logLoadedMsg:
		if msg.err != nil {
			m.logErr = msg.err.Error()
		} else {
			m.logErr = ""
			m.logLines = msg.lines
		}
		return m, nil

	case findingsLoadedMsg:
		if msg.err != nil {
			m.findErr = msg.err.Error()
		} else {
			m.findErr = ""
			m.findings = msg.findings
		}
		return m, nil

	case tickMsg:
		var cmds []tea.Cmd
		if m.projectDir != "" {
			cmds = append(cmds, loadLog(m.projectDir), loadFindings(m.projectDir))
		}
		cmds = append(cmds, tick(5*time.Second))
		return m, tea.Batch(cmds...)
	}
	return m, nil
}

func (m Model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch {
	case key.Matches(msg, Keys.Quit):
		m.quitting = true
		return m, tea.Quit
	case key.Matches(msg, Keys.Help):
		m.showHelp = !m.showHelp
		return m, nil
	case key.Matches(msg, Keys.Tab):
		switch m.activeTab {
		case tabLog:
			m.activeTab = tabFindings
		case tabFindings:
			m.activeTab = tabTraffic
		default:
			m.activeTab = tabLog
		}
		m.selected = 0
		return m, nil
	case key.Matches(msg, Keys.Refresh):
		m.loadingDev = true
		var cmds []tea.Cmd
		cmds = append(cmds, loadDevices(m.ex))
		if m.projectDir != "" {
			cmds = append(cmds, loadLog(m.projectDir), loadFindings(m.projectDir))
		}
		return m, tea.Batch(cmds...)
	case key.Matches(msg, Keys.Down):
		m.selected = clamp(m.selected+1, 0, m.activeListLen()-1)
		return m, nil
	case key.Matches(msg, Keys.Up):
		m.selected = clamp(m.selected-1, 0, m.activeListLen()-1)
		return m, nil
	}
	return m, nil
}

func (m Model) activeListLen() int {
	switch m.activeTab {
	case tabFindings:
		return len(m.findings)
	case tabTraffic:
		return len(m.trafficLines())
	default:
		return len(m.logLines)
	}
}

// trafficLines filters the already-loaded log lines down to `flow` events
// (CONTRACTS §2) — no separate load Cmd needed, TailAuditLog already parses
// every event type.
func (m Model) trafficLines() []LogLine {
	var out []LogLine
	for _, l := range m.logLines {
		if l.Type == "flow" {
			out = append(out, l)
		}
	}
	return out
}

func clamp(v, lo, hi int) int {
	if hi < lo {
		return 0
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
