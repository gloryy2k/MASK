package daemon

import (
	"context"
	"testing"
	"time"

	"github.com/glory/mask/internal/core"
)

// TestApproverTimesOutAndDenies is the Phase 5 gap daemon_test.go's
// "no approver" cases don't cover: letting the timeout itself fire (not
// ctx.Done, not a resolve) must return DecisionTimeout - CONTRACTS §6 step 4
// ("Mặc định deny; timeout → deny"), the actual default-deny path an async
// caller with no shared terminal hits if nobody ever answers.
func TestApproverTimesOutAndDenies(t *testing.T) {
	a := newAsyncApprover(20 * time.Millisecond)
	start := time.Now()
	decision, err := a.Approve(context.Background(), core.ApprovalRequest{ApprovalID: "a1"})
	if err != nil {
		t.Fatalf("want no error, got %v", err)
	}
	if decision != core.DecisionTimeout {
		t.Fatalf("want DecisionTimeout, got %v", decision)
	}
	if elapsed := time.Since(start); elapsed < 20*time.Millisecond {
		t.Fatalf("returned before the timeout elapsed: %v", elapsed)
	}
}

// TestResolveAfterTimeoutReturnsFalse: once Approve has already returned via
// the timeout, the approval_id is gone from the pending map - a Resolve that
// loses the race (e.g. a slow human clicking "allow" right as the clock
// runs out) must report false, not silently succeed on a decision nobody's
// Approve call is listening for anymore.
func TestResolveAfterTimeoutReturnsFalse(t *testing.T) {
	a := newAsyncApprover(10 * time.Millisecond)
	done := make(chan core.Decision, 1)
	go func() {
		d, _ := a.Approve(context.Background(), core.ApprovalRequest{ApprovalID: "a1"})
		done <- d
	}()

	select {
	case d := <-done:
		if d != core.DecisionTimeout {
			t.Fatalf("want DecisionTimeout, got %v", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Approve never returned")
	}

	if a.resolve("a1", core.DecisionAllow) {
		t.Fatal("want false: nothing should still be waiting on a1 after it timed out")
	}
}
