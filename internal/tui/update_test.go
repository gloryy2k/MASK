package tui

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/glory/mask/internal/device"
	"github.com/glory/mask/internal/mastg"
)

func newTestModel() Model {
	m := New(device.RealExecutor{}, "", nil, "", nil, "")
	m.width, m.height = 100, 30
	return m
}

func TestWindowSizeMsgUpdatesDimensions(t *testing.T) {
	m := newTestModel()
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	nm := next.(Model)
	if nm.width != 120 || nm.height != 40 {
		t.Fatalf("want 120x40, got %dx%d", nm.width, nm.height)
	}
}

func TestTabKeyTogglesActiveTab(t *testing.T) {
	m := newTestModel()
	if m.activeTab != tabLog {
		t.Fatalf("default tab should be Log")
	}
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyTab})
	nm := next.(Model)
	if nm.activeTab != tabFindings {
		t.Fatalf("tab key should switch to Findings")
	}
	next, _ = nm.Update(tea.KeyMsg{Type: tea.KeyTab})
	nm = next.(Model)
	if nm.activeTab != tabTraffic {
		t.Fatalf("tab key should switch to Traffic")
	}
	next, _ = nm.Update(tea.KeyMsg{Type: tea.KeyTab})
	nm = next.(Model)
	if nm.activeTab != tabLog {
		t.Fatalf("tab key should cycle back to Log")
	}
}

func TestQuitKeyQuits(t *testing.T) {
	m := newTestModel()
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")})
	nm := next.(Model)
	if !nm.quitting {
		t.Fatal("q should set quitting")
	}
	if cmd == nil {
		t.Fatal("q should return a quit command")
	}
}

func TestDevicesLoadedMsgPopulatesAndClearsLoading(t *testing.T) {
	m := newTestModel()
	m.loadingDev = true
	next, _ := m.Update(devicesLoadedMsg{devices: []device.Capability{{Serial: "emulator-5554"}}})
	nm := next.(Model)
	if nm.loadingDev {
		t.Fatal("loadingDev should clear once devices arrive")
	}
	if len(nm.devices) != 1 || nm.devices[0].Serial != "emulator-5554" {
		t.Fatalf("devices not set: %+v", nm.devices)
	}
}

func TestDevicesLoadedMsgErrorClearsList(t *testing.T) {
	m := newTestModel()
	m.devices = []device.Capability{{Serial: "stale"}}
	next, _ := m.Update(devicesLoadedMsg{err: errTest{}})
	nm := next.(Model)
	if nm.devicesErr == "" || len(nm.devices) != 0 {
		t.Fatalf("error should clear stale devices and set devicesErr: %+v", nm)
	}
}

func TestSelectionClampsWithinActiveTabBounds(t *testing.T) {
	m := newTestModel()
	f, _ := mastg.NewFinding("MASTG-TEST-0242", "f-0001", "fail", "medium", "agent")
	m.findings = []mastg.Finding{f}
	m.activeTab = tabFindings

	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("j")}) // down past the only item
	nm := next.(Model)
	if nm.selected != 0 {
		t.Fatalf("selected should clamp at 0 with a single-item list, got %d", nm.selected)
	}

	next, _ = nm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("k")}) // up below 0
	nm = next.(Model)
	if nm.selected != 0 {
		t.Fatalf("selected should clamp at 0, got %d", nm.selected)
	}
}

type errTest struct{}

func (errTest) Error() string { return "boom" }
