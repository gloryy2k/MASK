package tui

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/glory/mask/internal/core"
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

	case busEventMsg:
		return m.handleBusEvent(msg.ev)

	case tea.MouseMsg:
		return m.handleMouse(msg)
	}
	return m, nil
}

// moveSelection is the one place ↑/↓ and the mouse wheel move the cursor -
// whichever list is focused (Actions sidebar's commands, or the active
// tab's own list).
func (m Model) moveSelection(delta int) (tea.Model, tea.Cmd) {
	if m.focus == focusActions {
		m.actionIdx = clamp(m.actionIdx+delta, 0, len(actionSpecs)-1)
		return m, nil
	}
	m.selected = clamp(m.selected+delta, 0, m.activeListLen()-1)
	return m, nil
}

// handleBusEvent keeps m.approvals in sync with the attached daemon's own
// Bus: a new "approval.requested" (today always actor=agent - only MCP tool
// calls submit into this daemon's Gate; a one-shot CLI command run
// separately has its own Gate/approver and never appears here) is appended;
// "approval.resolved" removes it, whether resolved from this TUI (y/n below)
// or by timeout (CONTRACTS §6 step 4).
func (m Model) handleBusEvent(ev core.Event) (tea.Model, tea.Cmd) {
	switch ev.Type {
	case "approval.requested":
		id, _ := ev.Fields["approval_id"].(string)
		title, _ := ev.Fields["title"].(string)
		target, _ := ev.Fields["target"].(string)
		deviceWide, _ := ev.Fields["device_wide"].(bool)
		var caps, argv []string
		if cs, ok := ev.Fields["capabilities"].([]string); ok {
			caps = cs
		}
		if av, ok := ev.Fields["argv"].([]string); ok {
			argv = av
		}
		m.approvals = append(m.approvals, pendingApproval{
			ID: id, Title: title, Target: target, DeviceWide: deviceWide,
			Capabilities: caps, Actor: string(ev.Actor), Argv: argv,
		})
	case "approval.resolved":
		id, _ := ev.Fields["approval_id"].(string)
		decision, _ := ev.Fields["decision"].(string)
		for i, a := range m.approvals {
			if a.ID == id {
				m.approvals = append(m.approvals[:i], m.approvals[i+1:]...)
				break
			}
		}
		if decision != "" {
			m.lastApproval = fmt.Sprintf("%s %s: %s", statusSymbol(decision), id, decision)
		}
		m.selected = clamp(m.selected, 0, len(m.approvals)-1)
	}
	return m, watchBus(m.approveSub)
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
		tabs := m.tabs()
		for i, t := range tabs {
			if t == m.activeTab {
				m.activeTab = tabs[(i+1)%len(tabs)]
				break
			}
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
	case m.activeTab == tabApprovals && (msg.String() == "y" || msg.String() == "n"):
		return m.resolveSelectedApproval(msg.String() == "y")
	case key.Matches(msg, Keys.Right):
		if m.resolve == nil { // Actions sidebar only exists standalone (no live daemon to bypass its gate)
			m.focus = focusActions
		}
		return m, nil
	case key.Matches(msg, Keys.Left):
		m.focus = focusMain
		return m, nil
	case key.Matches(msg, Keys.Down):
		return m.moveSelection(1)
	case key.Matches(msg, Keys.Up):
		return m.moveSelection(-1)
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
	case tabApprovals:
		return len(m.approvals)
	default:
		return len(m.logLines)
	}
}

// resolveSelectedApproval sends the human's y/N decision for the selected
// pending item straight to the attached daemon (d.Resolve) - the item
// disappears once the matching "approval.resolved" event comes back round
// the Bus (handleBusEvent), not optimistically here, so a timeout racing a
// keypress can't desync the list from what the Gate actually decided.
func (m Model) resolveSelectedApproval(allow bool) (tea.Model, tea.Cmd) {
	if m.selected < 0 || m.selected >= len(m.approvals) {
		return m, nil
	}
	a := m.approvals[m.selected]
	decision := core.DecisionDeny
	if allow {
		decision = core.DecisionAllow
	}
	if !m.resolve(a.ID, decision) {
		m.approveErr = a.ID + ": da het han hoac da duoc duyet roi"
	} else {
		m.approveErr = ""
	}
	return m, nil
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
