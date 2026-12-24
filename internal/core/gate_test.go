package core

import (
	"context"
	"io"
	"sync"
	"testing"
)

type stubApprover struct {
	decision Decision
	err      error
}

func (s stubApprover) Approve(_ context.Context, _ ApprovalRequest) (Decision, error) {
	return s.decision, s.err
}

// TestGateUnknownCapabilityDefaultDeny is CONTRACTS §10 invariant 4: a
// capability not in the closed class table must deny, never run.
func TestGateUnknownCapabilityDefaultDeny(t *testing.T) {
	g := NewGate(NewBus(io.Discard), stubApprover{decision: DecisionAllow}, nil)
	ran := false
	err := g.Execute(context.Background(), GatedAction{
		Capabilities: []string{"totally.unknown.capability"},
		Target:       "com.acme.bank",
		Run:          func() error { ran = true; return nil },
	})
	if err != ErrDenied {
		t.Fatalf("want ErrDenied, got %v", err)
	}
	if ran {
		t.Fatal("Run must not execute when capability is unknown (default-deny)")
	}
}

// TestGateDeviceWideAlwaysGated: device.wide.* always requires approval, and
// runs once approved.
func TestGateDeviceWideAlwaysGated(t *testing.T) {
	ran := false
	g := NewGate(NewBus(io.Discard), stubApprover{decision: DecisionAllow}, nil)
	err := g.Execute(context.Background(), GatedAction{
		Actor:        ActorAgent,
		Capabilities: []string{"device.wide.cert"},
		Target:       "device:emulator-5554",
		Argv:         []string{"su", "-c", "cp burp.pem /apex/.../cacerts/9a1c4f0e.0"},
		Title:        "install system CA",
		Run:          func() error { ran = true; return nil },
	})
	if err != nil {
		t.Fatalf("approved device.wide.cert should run, got err %v", err)
	}
	if !ran {
		t.Fatal("Run should have executed after approval")
	}
}

// TestGateNoApproverDefaultDenies: a gated action with no Approver wired must
// deny (CONTRACTS §6 step 4: "Mặc định deny; timeout → deny").
func TestGateNoApproverDefaultDenies(t *testing.T) {
	g := NewGate(NewBus(io.Discard), nil, nil)
	ran := false
	err := g.Execute(context.Background(), GatedAction{
		Capabilities: []string{"device.wide.proxy"},
		Target:       "device:emulator-5554",
		Run:          func() error { ran = true; return nil },
	})
	if err != ErrDenied {
		t.Fatalf("want ErrDenied with no approver, got %v", err)
	}
	if ran {
		t.Fatal("Run must not execute without approval")
	}
}

func TestGateApproverDenyBlocksRun(t *testing.T) {
	g := NewGate(NewBus(io.Discard), stubApprover{decision: DecisionDeny}, nil)
	ran := false
	err := g.Execute(context.Background(), GatedAction{
		Capabilities: []string{"frida.inject_custom"},
		Target:       "com.acme.bank",
		Run:          func() error { ran = true; return nil },
	})
	if err != ErrDenied {
		t.Fatalf("want ErrDenied, got %v", err)
	}
	if ran {
		t.Fatal("Run must not execute when denied")
	}
}

// TestGateEnforcedScopeDeniesBeforeApproval is the v1.x gate condition
// (CLAUDE.md, CONTRACTS §3 line 143): in enforced mode, an out-of-scope
// target is denied before classification/approval even runs - never reaches
// the Approver, and Run never executes, regardless of capability.
func TestGateEnforcedScopeDeniesBeforeApproval(t *testing.T) {
	scope := Scope{Mode: ScopeEnforced, AllowPackages: []string{"com.acme.bank"}}
	g := NewGate(NewBus(io.Discard), stubApprover{decision: DecisionAllow}, &scope)
	ran := false
	err := g.Execute(context.Background(), GatedAction{
		Capabilities: []string{"device.read"}, // non-gated - would run immediately if scope didn't block first
		Target:       "com.evil.app",
		Run:          func() error { ran = true; return nil },
	})
	if err != ErrDenied {
		t.Fatalf("want ErrDenied for out-of-scope target in enforced mode, got %v", err)
	}
	if ran {
		t.Fatal("Run must not execute when enforced scope denies the target")
	}
}

// TestGateSelfAttestScopeNeverBlocks: v0.1 default stays self-attest - an
// out-of-scope target only warns (scope.violation), it still runs.
func TestGateSelfAttestScopeNeverBlocks(t *testing.T) {
	scope := Scope{Mode: ScopeSelfAttest, AllowPackages: []string{"com.acme.bank"}}
	g := NewGate(NewBus(io.Discard), nil, &scope)
	ran := false
	err := g.Execute(context.Background(), GatedAction{
		Capabilities: []string{"device.read"},
		Target:       "com.other.app",
		Run:          func() error { ran = true; return nil },
	})
	if err != nil {
		t.Fatalf("self-attest must not block, got %v", err)
	}
	if !ran {
		t.Fatal("self-attest out-of-scope should still run (warn only)")
	}
}

// idCollectingApprover records every ApprovalID it's asked to decide, so a
// concurrency test can check none collided.
type idCollectingApprover struct {
	mu  sync.Mutex
	ids []string
}

func (a *idCollectingApprover) Approve(_ context.Context, req ApprovalRequest) (Decision, error) {
	a.mu.Lock()
	a.ids = append(a.ids, req.ApprovalID)
	a.mu.Unlock()
	return DecisionAllow, nil
}

// TestGateExecuteConcurrentAssignsUniqueApprovalIDs: `mask serve` lets more
// than one gated action run against the same Gate at once (an MCP agent and
// a human CLI/TUI both submitting to the same daemon) - run.go previously
// incremented nextID with no lock, so two Execute calls racing on it could
// get the same approval_id (a human approving what they think is one action
// could approve a different one). go test -race must find nothing here, and
// every approval_id handed out must be unique.
func TestGateExecuteConcurrentAssignsUniqueApprovalIDs(t *testing.T) {
	approver := &idCollectingApprover{}
	g := NewGate(NewBus(io.Discard), approver, nil)

	const n = 50
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			_ = g.Execute(context.Background(), GatedAction{
				Capabilities: []string{"device.wide.proxy"},
				Target:       "device:emulator-5554",
				Run:          func() error { return nil },
			})
		}()
	}
	wg.Wait()

	if len(approver.ids) != n {
		t.Fatalf("want %d approvals recorded, got %d", n, len(approver.ids))
	}
	seen := make(map[string]bool, n)
	for _, id := range approver.ids {
		if seen[id] {
			t.Fatalf("approval_id %q handed out more than once: %v", id, approver.ids)
		}
		seen[id] = true
	}
}

func TestGateNonGatedCapabilityRunsWithoutApproval(t *testing.T) {
	g := NewGate(NewBus(io.Discard), nil, nil) // no approver needed: not gated
	ran := false
	err := g.Execute(context.Background(), GatedAction{
		Capabilities: []string{"device.read"},
		Target:       "com.acme.bank",
		Run:          func() error { ran = true; return nil },
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ran {
		t.Fatal("non-gated action should run immediately without approval")
	}
}
