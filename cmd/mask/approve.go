package main

import (
	"context"

	"github.com/glory/mask/internal/core"
)

// cliApprover is v0.1's stand-in for the TUI/agent approval queue (W8):
// device-wide actions still go through core.Gate one at a time and are
// logged via approval.requested/resolved events either way (CONTRACTS §6);
// --approve is the human explicitly pre-consenting to THIS invocation before
// running it, not a way to skip the gate. Default (no --approve) denies,
// matching "Mặc định deny" (§6 step 4).
type cliApprover struct{ approve bool }

func (a cliApprover) Approve(_ context.Context, _ core.ApprovalRequest) (core.Decision, error) {
	if a.approve {
		return core.DecisionAllow, nil
	}
	return core.DecisionDeny, nil
}
