package tui

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/glory/mask/internal/core"
)

func newAttachedTestModel(resolve func(id string, decision core.Decision) bool) Model {
	m := newTestModel()
	ch := make(chan core.Event, 4)
	return m.Attach(ch, resolve, "http://127.0.0.1:1/ (header: ...)")
}

func TestAttachAddsApprovalsTab(t *testing.T) {
	m := newTestModel()
	if len(m.tabs()) != 3 {
		t.Fatalf("standalone model should have 3 tabs, got %d", len(m.tabs()))
	}
	m = m.Attach(make(chan core.Event), func(string, core.Decision) bool { return true }, "")
	tabs := m.tabs()
	if len(tabs) != 4 || tabs[3] != tabApprovals {
		t.Fatalf("attached model should add Approvals as the 4th tab, got %+v", tabs)
	}
}

func TestApprovalRequestedAddsPendingItem(t *testing.T) {
	m := newAttachedTestModel(func(string, core.Decision) bool { return true })
	ev := core.Event{Type: "approval.requested", Actor: core.ActorAgent, Fields: map[string]any{
		"approval_id": "ap1", "title": "cai CA he thong", "target": "device:emulator-5554",
		"device_wide": true, "capabilities": []string{"device.wide.cert"}, "argv": []string{"mask", "setup"},
	}}
	next, _ := m.Update(busEventMsg{ev: ev})
	nm := next.(Model)
	if len(nm.approvals) != 1 || nm.approvals[0].ID != "ap1" {
		t.Fatalf("expected 1 pending approval ap1, got %+v", nm.approvals)
	}
	if !nm.approvals[0].DeviceWide || nm.approvals[0].Actor != "agent" {
		t.Fatalf("fields not carried over: %+v", nm.approvals[0])
	}
}

func TestApprovalResolvedRemovesPendingItem(t *testing.T) {
	m := newAttachedTestModel(func(string, core.Decision) bool { return true })
	m.approvals = []pendingApproval{{ID: "ap1"}, {ID: "ap2"}}
	next, _ := m.Update(busEventMsg{ev: core.Event{Type: "approval.resolved", Fields: map[string]any{
		"approval_id": "ap1", "decision": "allow",
	}}})
	nm := next.(Model)
	if len(nm.approvals) != 1 || nm.approvals[0].ID != "ap2" {
		t.Fatalf("ap1 should be removed, got %+v", nm.approvals)
	}
	if nm.lastApproval == "" {
		t.Fatal("lastApproval feedback should be set")
	}
}

func TestYKeyResolvesSelectedApprovalAsAllow(t *testing.T) {
	var gotID string
	var gotDecision core.Decision
	m := newAttachedTestModel(func(id string, d core.Decision) bool {
		gotID, gotDecision = id, d
		return true
	})
	m.approvals = []pendingApproval{{ID: "ap1"}}
	m.activeTab = tabApprovals
	m.selected = 0

	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y")})
	nm := next.(Model)
	if gotID != "ap1" || gotDecision != core.DecisionAllow {
		t.Fatalf("expected resolve(ap1, allow), got (%s, %s)", gotID, gotDecision)
	}
	if nm.approveErr != "" {
		t.Fatalf("resolve succeeded, approveErr should be empty, got %q", nm.approveErr)
	}
}

func TestNKeyDeniesAndReportsFailure(t *testing.T) {
	m := newAttachedTestModel(func(id string, d core.Decision) bool { return false })
	m.approvals = []pendingApproval{{ID: "ap1"}}
	m.activeTab = tabApprovals
	m.selected = 0

	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("n")})
	nm := next.(Model)
	if nm.approveErr == "" {
		t.Fatal("resolve() returning false should set approveErr")
	}
}
