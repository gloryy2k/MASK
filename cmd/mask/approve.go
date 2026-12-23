package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/glory/mask/internal/core"
)

// cliApprover is v0.1's stand-in for the TUI/agent approval queue (W8):
// device-wide actions still go through core.Gate one at a time and are
// logged via approval.requested/resolved events either way (CONTRACTS §6).
// --approve is the human explicitly pre-consenting to THIS invocation before
// running it, not a way to skip the gate. Without --approve, an interactive
// tty gets a real per-action y/N prompt showing the exact argv (CONTRACTS §6
// step 4: "Người duyệt qua TUI/CLI"; step 5: destructive capabilities never
// batch-approve, which this satisfies structurally - Gate calls Approve once
// per action, so every prompt is its own). A non-interactive run (no
// --approve, stdin not a tty - e.g. CI) can't be prompted, so it denies,
// matching "Mặc định deny; timeout → deny".
type cliApprover struct{ approve bool }

func (a cliApprover) Approve(_ context.Context, req core.ApprovalRequest) (core.Decision, error) {
	if a.approve {
		return core.DecisionAllow, nil
	}
	// --json must print exactly one JSON object to stdout and nothing else
	// (CONTRACTS §1) - a prompt has nowhere to go there, so it falls back to
	// the plain default-deny instead of writing stray text.
	if flagJSON || !stdinIsTTY() {
		return core.DecisionDeny, nil
	}
	return promptApproval(req)
}

func stdinIsTTY() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func promptApproval(req core.ApprovalRequest) (core.Decision, error) {
	fmt.Printf("\n○ can duyet: %s\n", req.Title)
	fmt.Printf("  target: %s  capabilities: %v\n", req.Target, req.Capabilities)
	fmt.Printf("  argv: %s\n", strings.Join(req.Argv, " "))
	fmt.Print("  Duyet hanh dong nay? [y/N]: ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return core.DecisionTimeout, nil
	}
	if isApprovalYes(line) {
		return core.DecisionAllow, nil
	}
	return core.DecisionDeny, nil
}

// isApprovalYes is the only non-trivial logic in the interactive approval
// prompt (everything else is I/O), split out so it has its own test -
// anything but an explicit y/yes must deny (CONTRACTS §6 step 4: mac dinh deny).
func isApprovalYes(line string) bool {
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes"
}
