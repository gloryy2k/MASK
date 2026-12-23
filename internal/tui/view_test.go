package tui

import (
	"strings"
	"testing"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/device"
)

func TestViewBelowMinimumSizeShowsMessage(t *testing.T) {
	m := New(device.RealExecutor{}, "t1", nil, "", nil, "")
	m.width, m.height = 40, 10
	out := m.View()
	if !strings.Contains(out, "terminal quá nhỏ") {
		t.Fatalf("expected a too-small message, got:\n%s", out)
	}
}

func TestViewRendersScopeBarAndTabs(t *testing.T) {
	proj := &core.ProjectConfig{
		Name: "acme-banking-2026", Device: "emulator-5554",
		Target: core.Target{Package: "com.acme.bank"},
		Scope:  core.Scope{AllowPackages: []string{"com.acme.bank"}},
	}
	m := New(device.RealExecutor{}, "acme-banking-2026", proj, "/tmp/acme", nil, "")
	m.width, m.height = 100, 30

	out := m.View()
	if !strings.Contains(out, "com.acme.bank") {
		t.Fatalf("scope bar should show the target package:\n%s", out)
	}
	if !strings.Contains(out, "Log") || !strings.Contains(out, "Findings") {
		t.Fatalf("main pane should show both tabs:\n%s", out)
	}
	if !strings.Contains(out, "thoát") {
		t.Fatalf("status bar should show key hints:\n%s", out)
	}
}

func TestViewNoProjectShowsGuidance(t *testing.T) {
	m := New(device.RealExecutor{}, "", nil, "", nil, "")
	m.width, m.height = 100, 30
	out := m.View()
	if !strings.Contains(out, "mask init") {
		t.Fatalf("no-project state should point at 'mask init':\n%s", out)
	}
}

func TestViewHelpOverlayToggles(t *testing.T) {
	m := New(device.RealExecutor{}, "t1", nil, "", nil, "")
	m.width, m.height = 100, 30
	m.showHelp = true
	out := m.View()
	if !strings.Contains(out, "trợ giúp") {
		t.Fatalf("help overlay should render:\n%s", out)
	}
}

func TestRenderTrafficShowsFlowEvents(t *testing.T) {
	m := New(device.RealExecutor{}, "t1", &core.ProjectConfig{}, "/tmp/proj", nil, "")
	m.width, m.height = 100, 30
	m.activeTab = tabTraffic
	m.logLines = []LogLine{
		{Type: "step", Raw: map[string]any{"name": "probe"}}, // non-flow, must be filtered out
		{Type: "flow", TS: "2026-12-08T14:22:07Z", Raw: map[string]any{
			"host": "api.acme.com", "method": "POST", "path": "/login", "status": float64(200), "decrypted": true,
		}},
	}
	out := m.renderTraffic(80)
	if !strings.Contains(out, "api.acme.com") || !strings.Contains(out, "decrypted") {
		t.Fatalf("want the flow event rendered, got:\n%s", out)
	}
	if strings.Contains(out, "probe") {
		t.Fatalf("non-flow log lines must not leak into Traffic:\n%s", out)
	}
}

func TestRenderTrafficEmptyShowsGuidance(t *testing.T) {
	m := New(device.RealExecutor{}, "t1", &core.ProjectConfig{}, "/tmp/proj", nil, "")
	m.width, m.height = 100, 30
	out := m.renderTraffic(80)
	if !strings.Contains(out, "mask run") {
		t.Fatalf("empty Traffic should point at how to get flows, got:\n%s", out)
	}
}

func TestViewQuittingIsBlank(t *testing.T) {
	m := New(device.RealExecutor{}, "t1", nil, "", nil, "")
	m.width, m.height = 100, 30
	m.quitting = true
	if out := m.View(); out != "" {
		t.Fatalf("quitting view should be blank, got %q", out)
	}
}
