package modes

import (
	"context"
	"fmt"

	"github.com/glory/mask/internal/verify"
)

// RunInput wires everything RunLadder needs, with the device/frida/verify
// seams as plain funcs so cmd/mask can pass real ones and tests can pass
// fakes — the same testability pattern as device.Executor/core.Gate.
type RunInput struct {
	Module *Module
	Ladder []Mode // pre-selected+reordered (SelectLadder, Reorder)

	FridaBin string
	Target   Target
	Pkg      string

	// ResolvePID is only called before an "attach" mode; nil is fine if the
	// ladder has no attach modes.
	ResolvePID func(ctx context.Context) (int, error)

	// RunFrida executes the built argv and blocks for the observation
	// window (the caller bounds this with ctx, e.g. a window_sec timeout).
	// Takes mode too so the caller can route it through core.Gate with that
	// mode's own Capabilities (most are ungated frida.inject, but e.g.
	// zygisk-trustmgr also declares device.module_cfg, which is gated).
	RunFrida func(ctx context.Context, mode Mode, argv []string) error

	// Observe collects what happened during the window (nil => verify is
	// skipped, Overall stays "unknown"). Takes the mode just tried, so a
	// caller which doesn't care can ignore it.
	Observe func(ctx context.Context, mode Mode) ([]verify.HostObservation, error)

	BaselineDecrypted map[string]bool

	OnTry    func(mode Mode)
	OnResult func(mode Mode, out verify.Output, runErr error)
}

// RunOutput is one mode's final result (CONTRACTS §9 mask mode `data`).
type RunOutput struct {
	ModeUsed string
	Rung     int
	Verify   verify.Output
}

// RunLadder tries each mode in order, stopping at the first one whose verify
// result isn't "unknown" (CONTRACTS §7: unknown → mode engine coi là chưa
// thành công, leo rung tiếp). If RunFrida itself errors the mode engine also
// climbs to the next rung rather than giving up immediately — a crashed
// injection on one rung doesn't mean a different one won't work. Returns the
// last attempted result even when nothing succeeded, so the caller
// (ExitPartial) can report which rung it gave up on.
//
// If the ladder is exhausted and the LAST mode tried still errored (rather
// than running but staying verify-unknown), that error is returned instead
// of nil — notably core.ErrDenied when every remaining rung needed an
// approval the operator refused (CONTRACTS §10 invariant 4 must stay visible
// as a denial, not get silently reported as an inconclusive tls-probe).
func RunLadder(ctx context.Context, in RunInput) (RunOutput, error) {
	var last RunOutput
	var lastRunErr error
	for _, mode := range in.Ladder {
		if in.OnTry != nil {
			in.OnTry(mode)
		}

		pid := 0
		if mode.Launch == "attach" {
			if in.ResolvePID == nil {
				return last, fmt.Errorf("modes: mode %s needs launch=attach but no ResolvePID given", mode.ID)
			}
			p, err := in.ResolvePID(ctx)
			if err != nil {
				return last, fmt.Errorf("modes: resolve pid for %s: %w", mode.ID, err)
			}
			pid = p
		}

		argv, err := BuildArgv(in.FridaBin, in.Target, in.Module, mode, in.Pkg, pid)
		if err != nil {
			return last, err
		}

		runErr := in.RunFrida(ctx, mode, argv)
		lastRunErr = runErr

		var out verify.Output
		out.Overall, out.Confidence = "unknown", "low"
		if runErr == nil && in.Observe != nil {
			if hosts, obsErr := in.Observe(ctx, mode); obsErr == nil {
				out = verify.Evaluate(hosts, in.BaselineDecrypted)
			}
		}

		if in.OnResult != nil {
			in.OnResult(mode, out, runErr)
		}
		last = RunOutput{ModeUsed: mode.ID, Rung: mode.Rung, Verify: out}

		if runErr == nil && out.Overall != "unknown" {
			return last, nil
		}
	}
	return last, lastRunErr
}
