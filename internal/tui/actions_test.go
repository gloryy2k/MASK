package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/device"
)

func actionsTestModel() Model {
	proj := &core.ProjectConfig{Name: "t1", Device: "emulator-5554", Target: core.Target{Package: "com.acme.bank"}}
	m := New(device.RealExecutor{}, "t1", proj, "/tmp/t1", nil, "/path/to/mask")
	m.width, m.height = 100, 30
	m.focus = focusActions
	return m
}

func TestBuildArgvPositionalAndFlag(t *testing.T) {
	m := actionsTestModel()

	scan := actionSpecs[2] // "scan <pkg>"
	if scan.ArgLabel != "pkg" {
		t.Fatalf("actionSpecs[2] changed, got %+v", scan)
	}
	argv := m.buildArgv(scan, "com.acme.bank", false)
	want := "scan com.acme.bank --project t1 --device emulator-5554"
	if got := strings.Join(argv, " "); got != want {
		t.Fatalf("want %q, got %q", want, got)
	}

	setup := actionSpecs[3] // "setup" (--ca-cert flag, not positional)
	if setup.ArgFlag != "--ca-cert" {
		t.Fatalf("actionSpecs[3] changed, got %+v", setup)
	}
	argv = m.buildArgv(setup, "burp.pem", true)
	want = "setup --ca-cert burp.pem --project t1 --device emulator-5554 --plan --json"
	if got := strings.Join(argv, " "); got != want {
		t.Fatalf("want %q, got %q", want, got)
	}
}

func TestDefaultArgPrefillsPkgFromProject(t *testing.T) {
	m := actionsTestModel()
	run := actionSpecs[4] // "run <pkg>"
	if got := m.defaultArg(run); got != "com.acme.bank" {
		t.Fatalf("want project's own package as default, got %q", got)
	}
	setup := actionSpecs[3]
	if got := m.defaultArg(setup); got != "" {
		t.Fatalf("ca-cert has no sensible default, got %q", got)
	}
}

func TestEnterOnArgActionGoesToInputStage(t *testing.T) {
	m := actionsTestModel()
	m.actionIdx = 2 // scan <pkg>
	next, cmd := m.enterSelectedAction()
	nm := next.(Model)
	if nm.actionStage != stageInput {
		t.Fatalf("want stageInput, got %v", nm.actionStage)
	}
	if nm.actionInput != "com.acme.bank" {
		t.Fatalf("want prefilled pkg, got %q", nm.actionInput)
	}
	if cmd != nil {
		t.Fatalf("entering input stage must not launch anything yet")
	}
}

func TestEnterOnNoArgNoConfirmActionRunsImmediately(t *testing.T) {
	m := actionsTestModel()
	m.actionIdx = 0 // doctor: no arg, no confirm
	_, cmd := m.enterSelectedAction()
	if cmd == nil {
		t.Fatal("doctor should launch straight away (no input/confirm stage)")
	}
}

func TestEscFromInputStageResetsToList(t *testing.T) {
	m := actionsTestModel()
	m.actionIdx = 2
	next, _ := m.enterSelectedAction()
	nm := next.(Model)
	next, _ = nm.handleActionInputKey(tea.KeyMsg{Type: tea.KeyEsc})
	nm = next.(Model)
	if nm.actionStage != stageList || nm.actionInput != "" {
		t.Fatalf("Esc should reset to stageList with empty input, got stage=%v input=%q", nm.actionStage, nm.actionInput)
	}
}

func TestEmptyInputSubmitShowsErrorNotConfirm(t *testing.T) {
	m := actionsTestModel()
	m.actionIdx = 2
	next, _ := m.enterSelectedAction()
	nm := next.(Model)
	nm.actionInput = "   "
	next, _ = nm.handleActionInputKey(tea.KeyMsg{Type: tea.KeyEnter})
	nm = next.(Model)
	if nm.actionStage != stageInput || nm.actionErr == "" {
		t.Fatalf("blank input must not advance to confirm, got stage=%v err=%q", nm.actionStage, nm.actionErr)
	}
}

func TestSubmitInputForNoPlanActionGoesStraightToConfirm(t *testing.T) {
	m := actionsTestModel()
	m.actionIdx = 2 // scan: HasPlan=false
	next, _ := m.enterSelectedAction()
	nm := next.(Model)
	next, cmd := nm.handleActionInputKey(tea.KeyMsg{Type: tea.KeyEnter})
	nm = next.(Model)
	if nm.actionStage != stageConfirm {
		t.Fatalf("want stageConfirm, got %v", nm.actionStage)
	}
	if cmd != nil {
		t.Fatalf("scan has no --plan support, confirm should need no subprocess call yet")
	}
}

func TestRightLeftKeysSwitchFocus(t *testing.T) {
	m := actionsTestModel()
	m.focus = focusMain
	next, _ := m.handleKey(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("l")})
	nm := next.(Model)
	if nm.focus != focusActions {
		t.Fatalf("l should focus the Actions panel, got %v", nm.focus)
	}
	next, _ = nm.handleKey(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("h")})
	nm = next.(Model)
	if nm.focus != focusMain {
		t.Fatalf("h should focus back to main, got %v", nm.focus)
	}
}

func TestUpDownMovesActionIdxOnlyWhenActionsFocused(t *testing.T) {
	m := actionsTestModel()
	m.focus = focusMain
	m.selected = 0
	m.actionIdx = 0
	next, _ := m.handleKey(tea.KeyMsg{Type: tea.KeyDown})
	nm := next.(Model)
	if nm.actionIdx != 0 {
		t.Fatalf("Down with focus=main must not move actionIdx, got %d", nm.actionIdx)
	}

	nm.focus = focusActions
	next, _ = nm.handleKey(tea.KeyMsg{Type: tea.KeyDown})
	nm = next.(Model)
	if nm.actionIdx != 1 {
		t.Fatalf("Down with focus=actions should move actionIdx to 1, got %d", nm.actionIdx)
	}
	if nm.selected != 0 {
		t.Fatalf("Down with focus=actions must not move the main pane's selected, got %d", nm.selected)
	}
}

func TestFinishActionSetsLastRunAndResets(t *testing.T) {
	m := actionsTestModel()
	m.actionStage = stageConfirm
	next, cmd := m.finishAction(actionDoneMsg{sub: "scan", err: nil})
	nm := next.(Model)
	if nm.actionStage != stageList {
		t.Fatalf("want reset to stageList after a run, got %v", nm.actionStage)
	}
	if !strings.Contains(nm.lastRun, "✓") || !strings.Contains(nm.lastRun, "scan") {
		t.Fatalf("want a success lastRun mentioning scan, got %q", nm.lastRun)
	}
	if cmd == nil {
		t.Fatal("finishing a run must trigger a refresh (log/findings/devices)")
	}
}
