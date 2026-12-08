package tui

import (
	"context"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/device"
)

const maxLogLines = 500

// loadDevices probes every adb-visible device (CONTRACTS §4 — read-only,
// never gated). I/O stays inside this Cmd, never in Update (tui-design skill).
func loadDevices(ex device.Executor) tea.Cmd {
	return func() tea.Msg {
		ctx := context.Background()
		serials, err := device.ListSerials(ctx, ex)
		if err != nil {
			return devicesLoadedMsg{err: err}
		}
		caps := make([]device.Capability, 0, len(serials))
		for _, s := range serials {
			caps = append(caps, device.Probe(ctx, ex, s))
		}
		return devicesLoadedMsg{devices: caps}
	}
}

func loadLog(dir string) tea.Cmd {
	return func() tea.Msg {
		lines, err := TailAuditLog(dir, maxLogLines)
		return logLoadedMsg{lines: lines, err: err}
	}
}

func loadFindings(dir string) tea.Cmd {
	return func() tea.Msg {
		findings, err := core.LoadFindings(dir)
		return findingsLoadedMsg{findings: findings, err: err}
	}
}

// tick re-triggers a log/findings reload every interval, so the dashboard
// reflects what a separate `mask setup`/`scan` run just wrote.
func tick(d time.Duration) tea.Cmd {
	return tea.Tick(d, func(time.Time) tea.Msg { return tickMsg{} })
}
