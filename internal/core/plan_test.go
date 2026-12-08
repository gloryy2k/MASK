package core

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/glory/mask/test/fakedevice"
)

// steps mirrors the CONTRACTS §1 --plan example (probe abi, install system CA).
func sampleSteps() []StepFunc {
	return []StepFunc{
		func() PlanStep {
			return PlanStep{
				Desc:       "probe abi",
				Argv:       []string{"adb", "-s", "emulator-5554", "shell", "getprop", "ro.product.cpu.abi"},
				Capability: "device.read",
			}
		},
		func() PlanStep {
			return PlanStep{
				Desc:       "install system CA",
				Argv:       []string{"su", "-c", "cp burp.pem /apex/com.android.conscrypt/cacerts/9a1c4f0e.0"},
				Capability: "device.wide.cert",
				Gated:      true,
			}
		},
	}
}

// TestPlanArgvSinglePath is the CONTRACTS §10 invariant 1 test: the argv
// printed by --plan must be byte-identical to the argv actually executed.
func TestPlanArgvSinglePath(t *testing.T) {
	ctx := context.Background()

	dryPlan, err := RunHarness(ctx, "setup", true, func(PlanStep) error {
		t.Fatal("dry run must not exec any step")
		return nil
	}, sampleSteps()...)
	if err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if len(dryPlan.Steps) != 2 || !dryPlan.DryRun {
		t.Fatalf("unexpected dry plan: %+v", dryPlan)
	}

	fake := &fakedevice.Fake{}
	execPlan, err := RunHarness(ctx, "setup", false, func(s PlanStep) error {
		_, _, err := fake.Exec(ctx, s.Argv)
		return err
	}, sampleSteps()...)
	if err != nil {
		t.Fatalf("exec run: %v", err)
	}

	if len(fake.Calls) != len(dryPlan.Steps) {
		t.Fatalf("want %d execs, fake recorded %d", len(dryPlan.Steps), len(fake.Calls))
	}
	for i := range dryPlan.Steps {
		planArgvJSON, _ := json.Marshal(dryPlan.Steps[i].Argv)
		execArgvJSON, _ := json.Marshal(execPlan.Steps[i].Argv)
		execdArgvJSON, _ := json.Marshal(fake.Calls[i])

		if string(planArgvJSON) != string(execArgvJSON) {
			t.Fatalf("step %d: --plan argv %s != run-plan argv %s", i, planArgvJSON, execArgvJSON)
		}
		if string(planArgvJSON) != string(execdArgvJSON) {
			t.Fatalf("step %d: --plan argv %s != argv actually exec'd %s", i, planArgvJSON, execdArgvJSON)
		}
	}
}

// TestPlanStopsOnFirstError ensures RunHarness doesn't run later steps once one fails.
func TestPlanStopsOnFirstError(t *testing.T) {
	ctx := context.Background()
	ran := 0
	_, err := RunHarness(ctx, "setup", false, func(PlanStep) error {
		ran++
		if ran == 1 {
			return context.DeadlineExceeded
		}
		return nil
	}, sampleSteps()...)
	if err == nil {
		t.Fatal("expected error from first step to stop the run")
	}
	if ran != 1 {
		t.Fatalf("want exactly 1 step executed before stopping, got %d", ran)
	}
}
