package actions

import (
	"context"

	"github.com/glory/mask/internal/core"
)

// StatusOf is the 2-value status string every step event uses.
func StatusOf(ok bool) string {
	if ok {
		return "ok"
	}
	return "skipped"
}

// RunGatedSteps routes each step through the gate as its OWN GatedAction —
// one approval per step, never a single blanket approval for the whole
// sequence (CONTRACTS §6.5: destructive capability classes never batch
// "approve all"). Stops at the first denial/error.
func RunGatedSteps(ctx context.Context, gate *core.Gate, actor core.Actor, target, titlePrefix string, steps []core.StepFunc, exec func(core.PlanStep) error) error {
	for _, sf := range steps {
		s := sf()
		err := gate.Execute(ctx, core.GatedAction{
			Actor: actor, Capabilities: capsFromPlanStep(s), Target: target,
			Title: titlePrefix + ": " + s.Desc, Argv: s.Argv,
			Run: func() error { return exec(s) },
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func capsFromPlanStep(s core.PlanStep) []string {
	if s.Capability == "" {
		return nil
	}
	return []string{s.Capability}
}
