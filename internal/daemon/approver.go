// Package daemon holds the long-lived, single-project state `mask serve`
// keeps alive across many calls - unlike every other command, which builds
// a fresh internal/core.Bus/Gate/Queue per invocation and exits. It adds no
// new internal/core API: it's just a caller that happens to live longer and
// subscribes to the Bus the same way the TUI already does (PLAN.md Part 4 -
// agent is "just another actor hitting the same gate").
package daemon

import (
	"context"
	"sync"
	"time"

	"github.com/glory/mask/internal/core"
)

// asyncApprover answers core.Gate's Approve call without a shared terminal:
// it blocks the calling goroutine (same contract CLI's interactive y/N
// prompt already honors) until Resolve is called for the same approval_id,
// or the timeout fires. CONTRACTS §6 step 4: "Mặc định deny; timeout → deny."
type asyncApprover struct {
	mu      sync.Mutex
	pending map[string]chan core.Decision
	timeout time.Duration
}

func newAsyncApprover(timeout time.Duration) *asyncApprover {
	return &asyncApprover{pending: make(map[string]chan core.Decision), timeout: timeout}
}

func (a *asyncApprover) Approve(ctx context.Context, req core.ApprovalRequest) (core.Decision, error) {
	ch := make(chan core.Decision, 1)
	a.mu.Lock()
	a.pending[req.ApprovalID] = ch
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.pending, req.ApprovalID)
		a.mu.Unlock()
	}()

	timer := time.NewTimer(a.timeout)
	defer timer.Stop()
	select {
	case d := <-ch:
		return d, nil
	case <-timer.C:
		return core.DecisionTimeout, nil
	case <-ctx.Done():
		return core.DecisionTimeout, nil
	}
}

// resolve delivers a human decision to the Approve call waiting on
// approvalID. Returns false if nothing is (or is no longer) waiting on it -
// e.g. it already timed out, or the id is unknown/already resolved.
func (a *asyncApprover) resolve(approvalID string, decision core.Decision) bool {
	a.mu.Lock()
	ch, ok := a.pending[approvalID]
	a.mu.Unlock()
	if !ok {
		return false
	}
	select {
	case ch <- decision:
		return true
	default:
		return false // already resolved/timed out concurrently
	}
}
