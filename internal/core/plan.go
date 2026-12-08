package core

import "context"

// PlanStep is one step of a --plan (CONTRACTS §1).
type PlanStep struct {
	N          int      `json:"n"`
	Desc       string   `json:"desc"`
	Argv       []string `json:"argv"`
	Capability string   `json:"capability"`
	Gated      bool     `json:"gated,omitempty"`
}

// Plan is the `--plan --json` output shape (CONTRACTS §1).
type Plan struct {
	SchemaVersion string     `json:"schema_version"`
	Command       string     `json:"command"`
	DryRun        bool       `json:"dry_run"`
	Steps         []PlanStep `json:"steps"`
}

// StepFunc builds one step. It is the ONLY place a step's argv is constructed;
// RunHarness calls it exactly once and reuses the result for both the printed
// plan and the actual exec, so they are byte-identical by construction
// (CONTRACTS §10 invariant 1 — argv single-path).
type StepFunc func() PlanStep

// BuildPlan evaluates each StepFunc once, in order, numbering steps from 1.
func BuildPlan(command string, steps ...StepFunc) Plan {
	p := Plan{SchemaVersion: SchemaVersion, Command: command}
	for i, f := range steps {
		s := f()
		s.N = i + 1
		p.Steps = append(p.Steps, s)
	}
	return p
}

// RunHarness builds the plan once via BuildPlan. If dryRun, it returns the
// plan without executing anything. Otherwise it execs each step's Argv, in
// order, via exec, stopping at the first error. exec never sees a
// reconstructed argv — only the exact PlanStep that was placed in the plan.
func RunHarness(_ context.Context, command string, dryRun bool, exec func(step PlanStep) error, steps ...StepFunc) (Plan, error) {
	p := BuildPlan(command, steps...)
	p.DryRun = dryRun
	if dryRun {
		return p, nil
	}
	for _, s := range p.Steps {
		if err := exec(s); err != nil {
			return p, err
		}
	}
	return p, nil
}
