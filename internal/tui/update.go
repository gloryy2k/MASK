package tui

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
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

	case planLoadedMsg:
		if msg.err != nil {
			m.actionErr = msg.err.Error()
			m.actionPlan = nil
		} else {
			m.actionPlan = msg.plan
			m.actionErr = ""
		}
		return m, nil

	case actionDoneMsg:
		return m.finishAction(msg)
	}
	return m, nil
}

func (m Model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch m.actionStage {
	case stageInput:
		return m.handleActionInputKey(msg)
	case stageConfirm:
		return m.handleActionConfirmKey(msg)
	}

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
	case key.Matches(msg, Keys.Right):
		m.focus = focusActions
		return m, nil
	case key.Matches(msg, Keys.Left):
		m.focus = focusMain
		return m, nil
	case key.Matches(msg, Keys.Down):
		if m.focus == focusActions {
			m.actionIdx = clamp(m.actionIdx+1, 0, len(actionSpecs)-1)
			return m, nil
		}
		m.selected = clamp(m.selected+1, 0, m.activeListLen()-1)
		return m, nil
	case key.Matches(msg, Keys.Up):
		if m.focus == focusActions {
			m.actionIdx = clamp(m.actionIdx-1, 0, len(actionSpecs)-1)
			return m, nil
		}
		m.selected = clamp(m.selected-1, 0, m.activeListLen()-1)
		return m, nil
	case key.Matches(msg, Keys.Enter):
		if m.focus == focusActions {
			return m.enterSelectedAction()
		}
	}
	return m, nil
}

// resetActionFlow drops back to the Actions panel's plain list - used
// whenever the user backs out (Esc) rather than finishing the flow.
func (m *Model) resetActionFlow() {
	m.actionStage = stageList
	m.actionInput, m.actionErr = "", ""
	m.actionPlan = nil
}

func (m Model) enterSelectedAction() (tea.Model, tea.Cmd) {
	spec := actionSpecs[m.actionIdx]
	if spec.ArgLabel != "" {
		m.actionStage = stageInput
		m.actionInput = m.defaultArg(spec)
		m.actionErr = ""
		return m, nil
	}
	m.actionInput = ""
	if !spec.Confirm {
		return m, runAction(m.binPath, spec.Sub, m.buildArgv(spec, "", false))
	}
	return m.goToConfirm(spec)
}

func (m Model) handleActionInputKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.Type {
	case tea.KeyEnter:
		spec := actionSpecs[m.actionIdx]
		arg := strings.TrimSpace(m.actionInput)
		if arg == "" {
			m.actionErr = "cần nhập giá trị"
			return m, nil
		}
		m.actionInput = arg
		return m.goToConfirm(spec)
	case tea.KeyEsc:
		m.resetActionFlow()
		return m, nil
	case tea.KeyCtrlC:
		m.quitting = true
		return m, tea.Quit
	case tea.KeyBackspace:
		if r := []rune(m.actionInput); len(r) > 0 {
			m.actionInput = string(r[:len(r)-1])
		}
		return m, nil
	case tea.KeySpace:
		m.actionInput += " "
		return m, nil
	case tea.KeyRunes:
		m.actionInput += string(msg.Runes)
		return m, nil
	}
	return m, nil
}

func (m Model) goToConfirm(spec actionSpec) (tea.Model, tea.Cmd) {
	m.actionStage = stageConfirm
	m.actionPlan, m.actionErr = nil, ""
	if spec.HasPlan {
		return m, loadPlan(m.binPath, m.buildArgv(spec, m.actionInput, true))
	}
	return m, nil
}

func (m Model) handleActionConfirmKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	spec := actionSpecs[m.actionIdx]
	switch {
	case key.Matches(msg, Keys.Enter):
		if spec.HasPlan && m.actionPlan == nil {
			return m, nil // plan still loading or failed - nothing to run yet
		}
		return m, runAction(m.binPath, spec.Sub, m.buildArgv(spec, m.actionInput, false))
	case key.Matches(msg, Keys.Back):
		m.resetActionFlow()
		return m, nil
	case key.Matches(msg, Keys.Quit):
		m.quitting = true
		return m, tea.Quit
	}
	return m, nil
}

// finishAction resumes the dashboard after the Actions tab's child process
// exits, and refreshes log/findings/devices - the child just wrote to the
// same audit.log this dashboard tails, so a plain reload is all it takes.
func (m Model) finishAction(msg actionDoneMsg) (tea.Model, tea.Cmd) {
	m.resetActionFlow()
	if msg.err != nil {
		var ee *exec.ExitError
		if errors.As(msg.err, &ee) {
			m.lastRun = fmt.Sprintf("✗ %s thất bại (exit %d)", msg.sub, ee.ExitCode())
		} else {
			m.lastRun = fmt.Sprintf("✗ %s lỗi: %s", msg.sub, msg.err.Error())
		}
	} else {
		m.lastRun = fmt.Sprintf("✓ %s xong", msg.sub)
	}
	var cmds []tea.Cmd
	cmds = append(cmds, loadDevices(m.ex))
	if m.projectDir != "" {
		cmds = append(cmds, loadLog(m.projectDir), loadFindings(m.projectDir))
	}
	return m, tea.Batch(cmds...)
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
