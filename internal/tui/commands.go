package tui

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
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

// loadPlan runs `<bin> <argv...>` (argv already ends in --plan --json) as a
// quick, blocking subprocess - --plan touches nothing (CONTRACTS §10
// invariant 1), so this is a plain tea.Cmd, not a terminal hand-off.
func loadPlan(bin string, argv []string) tea.Cmd {
	return func() tea.Msg {
		out, _ := exec.Command(bin, argv...).Output() // --plan always exits 0; a real failure shows up as env.OK=false below
		var env core.Envelope
		if err := json.Unmarshal(out, &env); err != nil {
			return planLoadedMsg{err: err}
		}
		if !env.OK {
			msg := "khong lay duoc plan"
			if env.Error != nil {
				msg = env.Error.Msg
			}
			return planLoadedMsg{err: errors.New(msg)}
		}
		b, err := json.Marshal(env.Data)
		if err != nil {
			return planLoadedMsg{err: err}
		}
		var plan core.Plan
		if err := json.Unmarshal(b, &plan); err != nil {
			return planLoadedMsg{err: err}
		}
		return planLoadedMsg{plan: &plan}
	}
}

// watchBus waits for the next event off an attached daemon's live Bus and
// turns it into a tea.Msg. Update must re-issue this Cmd after handling one
// (bubbletea's standard pattern for subscribing to an external channel) -
// a single call only ever delivers one event, it doesn't loop.
func watchBus(sub <-chan core.Event) tea.Cmd {
	return func() tea.Msg {
		ev, ok := <-sub
		if !ok {
			return nil
		}
		return busEventMsg{ev: ev}
	}
}

// runAction hands the real terminal to `<bin> <argv...>` for the duration of
// the run (tea.ExecProcess pauses this Program's own rendering) - the child
// is the unmodified `mask` CLI, approval prompt included, writing to the
// same audit.log this dashboard tails.
func runAction(bin, sub string, argv []string) tea.Cmd {
	c := exec.Command(bin, argv...)
	return tea.ExecProcess(c, func(err error) tea.Msg {
		return actionDoneMsg{sub: sub, err: err}
	})
}
