// Package tui is MASK's dashboard (CONTRACTS/PLAN.md Phần 5 redesign):
// scope strip always visible, a selectable device list, and Log/Findings
// tabs reading the project's audit.log / findings.json. It never mutates a
// device itself — gated/device-wide actions stay in the CLI commands
// (`mask setup`, `mask scan`, ...); this is a read-only viewer + refresh.
package tui

import (
	"time"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/device"
	"github.com/glory/mask/internal/mastg"
)

const minWidth, minHeight = 80, 24

type tab int

const (
	tabLog tab = iota
	tabFindings
	tabTraffic
)

func (t tab) String() string {
	switch t {
	case tabFindings:
		return "Findings"
	case tabTraffic:
		return "Traffic"
	default:
		return "Log"
	}
}

// focusArea picks which pane ↑/↓/Enter act on: the active tab's own list,
// or the Actions side panel's command list.
type focusArea int

const (
	focusMain focusArea = iota
	focusActions
)

// KeyMap centralizes bindings (tui-design skill: define centrally, not
// scattered through Update).
type KeyMap struct {
	Up, Down, Left, Right, Tab, Refresh, Help, Quit, Enter, Back key.Binding
}

var Keys = KeyMap{
	Up:      key.NewBinding(key.WithKeys("k", "up")),
	Down:    key.NewBinding(key.WithKeys("j", "down")),
	Left:    key.NewBinding(key.WithKeys("h", "left")),
	Right:   key.NewBinding(key.WithKeys("l", "right")),
	Tab:     key.NewBinding(key.WithKeys("tab")),
	Refresh: key.NewBinding(key.WithKeys("r")),
	Help:    key.NewBinding(key.WithKeys("?")),
	Quit:    key.NewBinding(key.WithKeys("q", "ctrl+c")),
	Enter:   key.NewBinding(key.WithKeys("enter")),
	Back:    key.NewBinding(key.WithKeys("esc")),
}

// actionStage is the Actions panel's own little state machine. stageList
// lives in the right sidebar; stageInput/stageConfirm borrow the main pane
// (more room for the argv/plan preview) while they're active.
type actionStage int

const (
	stageList actionStage = iota
	stageInput
	stageConfirm
)

// Model is the dashboard's whole state — single source of truth
// (tui-design skill: State Management).
type Model struct {
	width, height int

	ex          device.Executor
	projectName string
	projectDir  string
	project     *core.ProjectConfig
	projectErr  string

	devices    []device.Capability
	devicesErr string
	loadingDev bool

	activeTab tab
	logLines  []LogLine
	logErr    string
	findings  []mastg.Finding
	findErr   string
	selected  int

	showHelp bool
	quitting bool

	// Actions tab (control surface): launches the mask binary itself
	// (binPath, re-invoked via tea.ExecProcess) as a child that owns the
	// real terminal - its own human-mode output and interactive approval
	// prompt run unmodified, and it writes to the same audit.log this
	// dashboard tails, so resuming after it exits is just a refresh.
	binPath     string
	focus       focusArea
	actionIdx   int
	actionStage actionStage
	actionInput string
	actionPlan  *core.Plan
	actionErr   string
	lastRun     string
}

// New builds the initial Model. project may be nil (no --project given or
// it failed to load) — the dashboard still runs, showing only devices, and
// says plainly that project-scoped panes need one. binPath is the mask
// binary's own path (os.Executable()), used to launch Actions.
func New(ex device.Executor, projectName string, project *core.ProjectConfig, projectDir string, projectErr error, binPath string) Model {
	m := Model{ex: ex, projectName: projectName, project: project, projectDir: projectDir, binPath: binPath}
	if projectErr != nil {
		m.projectErr = projectErr.Error()
	}
	return m
}

// Init kicks off the initial loads. I/O lives in Cmds only (tui-design skill).
func (m Model) Init() tea.Cmd {
	cmds := []tea.Cmd{loadDevices(m.ex), tick(5 * time.Second)}
	if m.projectDir != "" {
		cmds = append(cmds, loadLog(m.projectDir), loadFindings(m.projectDir))
	}
	return tea.Batch(cmds...)
}
