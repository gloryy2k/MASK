package main

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/glory/mask/internal/core"
)

// emit prints the result on the one output channel the flags select — a
// single JSON envelope for --json, or human text otherwise (CONTRACTS §1) —
// and returns the error main() turns into the process exit code.
func emit(command string, runID *string, data any, errPayload *core.Error, exitCode int) error {
	env := core.NewEnvelope(command, runID, data)
	if errPayload != nil {
		env.Fail(errPayload)
	}
	if flagJSON {
		printJSON(env)
	} else {
		printHuman(env)
	}
	return exit(exitCode)
}

func printJSON(env *core.Envelope) {
	b, _ := json.Marshal(env)
	fmt.Println(string(b))
}

func printHuman(env *core.Envelope) {
	if env.OK {
		fmt.Printf("✓ %s ok\n", env.Command)
	} else {
		fmt.Printf("✗ %s: %s (%s)\n", env.Command, env.Error.Msg, env.Error.Code)
		if env.Error.Hint != "" {
			fmt.Printf("  hint: %s\n", env.Error.Hint)
		}
	}
	for _, w := range env.Warnings {
		fmt.Printf("○ warning[%s]: %s\n", w.Code, w.Msg)
	}
}

// printPlanHuman renders a --plan (dry-run) step list for the terminal.
func printPlanHuman(plan core.Plan) {
	fmt.Printf("▶ %s --plan (dry run, %d buoc)\n", plan.Command, len(plan.Steps))
	for _, s := range plan.Steps {
		gated := ""
		if s.Gated {
			gated = " [GATED: " + s.Capability + "]"
		}
		fmt.Printf("  %d. %s%s\n     %s\n", s.N, s.Desc, gated, strings.Join(s.Argv, " "))
	}
}
