package tui

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/mastg"
)

func clickLeft(x, y int) tea.MouseMsg {
	return tea.MouseMsg{X: x, Y: y, Action: tea.MouseActionPress, Button: tea.MouseButtonLeft}
}

func TestTabBarClickSwitchesTab(t *testing.T) {
	m := newTestModel()
	g := m.geometry()
	x := g.mainX + 2 + lipgloss.Width(styleTab.Render(tabLog.String())) + 1 // start of the 2nd tab
	y := g.bodyTop + 1

	next, _ := m.Update(clickLeft(x, y))
	nm := next.(Model)
	if nm.activeTab != tabFindings {
		t.Fatalf("want tabFindings, got %v (x=%d y=%d)", nm.activeTab, x, y)
	}
	if nm.selected != 0 {
		t.Fatalf("switching tab via click should reset selected, got %d", nm.selected)
	}
}

func TestListRowClickSelectsItem(t *testing.T) {
	m := newTestModel()
	for i := 0; i < 3; i++ {
		f, _ := mastg.NewFinding("MASTG-TEST-0242", "f-000"+string(rune('1'+i)), "fail", "medium", "agent")
		m.findings = append(m.findings, f)
	}
	m.activeTab = tabFindings

	g := m.geometry()
	y := g.bodyTop + 1 + 2 + 1 // +1 border, +2 (tab line + blank), +1 = 2nd row (index 1)
	next, _ := m.Update(clickLeft(g.mainX+2, y))
	nm := next.(Model)
	if nm.selected != 1 {
		t.Fatalf("want selected=1, got %d (y=%d)", nm.selected, y)
	}
}

func TestApprovalRowClickAccountsForExpandedSelected(t *testing.T) {
	m := newTestModel()
	m = m.Attach(make(chan core.Event), func(string, core.Decision) bool { return true }, "")
	m.activeTab = tabApprovals
	m.approvals = []pendingApproval{{ID: "a1", Title: "one"}, {ID: "a2", Title: "two"}}
	m.selected = 0 // item 0 is expanded: takes 3 rows, not 1

	g := m.geometry()
	y := g.bodyTop + 1 + 2 + 3 // past item 0's 3 expanded rows: should land on item 1
	next, _ := m.Update(clickLeft(g.mainX+2, y))
	nm := next.(Model)
	if nm.selected != 1 {
		t.Fatalf("want selected=1 (item 1, after item 0's expanded 3 rows), got %d", nm.selected)
	}
}

func TestWheelScrollsSelection(t *testing.T) {
	m := newTestModel()
	for i := 0; i < 3; i++ {
		f, _ := mastg.NewFinding("MASTG-TEST-0242", "f-000"+string(rune('1'+i)), "fail", "medium", "agent")
		m.findings = append(m.findings, f)
	}
	m.activeTab = tabFindings

	next, _ := m.Update(tea.MouseMsg{Button: tea.MouseButtonWheelDown})
	nm := next.(Model)
	if nm.selected != 1 {
		t.Fatalf("wheel down should move selection to 1, got %d", nm.selected)
	}
	next, _ = nm.Update(tea.MouseMsg{Button: tea.MouseButtonWheelUp})
	nm = next.(Model)
	if nm.selected != 0 {
		t.Fatalf("wheel up should move selection back to 0, got %d", nm.selected)
	}
}

func TestMouseIgnoredDuringActionInputStage(t *testing.T) {
	m := newTestModel()
	m.actionStage = stageInput
	m.activeTab = tabFindings

	next, _ := m.Update(clickLeft(0, 0))
	nm := next.(Model)
	if nm.activeTab != tabFindings || nm.selected != 0 {
		t.Fatalf("a click during the input flow must be ignored, got %+v", nm)
	}
}
