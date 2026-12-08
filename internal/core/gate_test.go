package core

import (
	"context"
	"io"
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
