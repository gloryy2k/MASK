package tui

import (
	"strings"
	"testing"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/device"
)

func TestViewBelowMinimumSizeShowsMessage(t *testing.T) {
	m := New(device.RealExecutor{}, "t1", nil, "", nil)
	m.width, m.height = 40, 10
	out := m.View()
	if !strings.Contains(out, "terminal qua nho") {
		t.Fatalf("expected a too-small message, got:\n%s", out)
	}
}

func TestViewRendersScopeBarAndTabs(t *testing.T) {
	proj := &core.ProjectConfig{
		Name: "acme-banking-2026", Device: "emulator-5554",
		Target: core.Target{Package: "com.acme.bank"},
		Scope:  core.Scope{AllowPackages: []string{"com.acme.bank"}},
	}
	m := New(device.RealExecutor{}, "acme-banking-2026", proj, "/tmp/acme", nil)
	m.width, m.height = 100, 30

	out := m.View()
	if !strings.Contains(out, "com.acme.bank") {
		t.Fatalf("scope bar should show the target package:\n%s", out)
	}
	if !strings.Contains(out, "Log") || !strings.Contains(out, "Findings") {
		t.Fatalf("main pane should show both tabs:\n%s", out)
	}
	if !strings.Contains(out, "thoat") {
		t.Fatalf("status bar should show key hints:\n%s", out)
	}
}

func TestViewNoProjectShowsGuidance(t *testing.T) {
	m := New(device.RealExecutor{}, "", nil, "", nil)
	m.width, m.height = 100, 30
	out := m.View()
	if !strings.Contains(out, "mask init") {
		t.Fatalf("no-project state should point at 'mask init':\n%s", out)
	}
}

func TestViewHelpOverlayToggles(t *testing.T) {
	m := New(device.RealExecutor{}, "t1", nil, "", nil)
	m.width, m.height = 100, 30
	m.showHelp = true
	out := m.View()
	if !strings.Contains(out, "tro giup") {
		t.Fatalf("help overlay should render:\n%s", out)
	}
}

func TestViewQuittingIsBlank(t *testing.T) {
	m := New(device.RealExecutor{}, "t1", nil, "", nil)
	m.width, m.height = 100, 30
	m.quitting = true
	if out := m.View(); out != "" {
		t.Fatalf("quitting view should be blank, got %q", out)
	}
}
