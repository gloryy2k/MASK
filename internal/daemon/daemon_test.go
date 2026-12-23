package daemon

import (
	"context"
	"testing"
	"time"

	"github.com/glory/mask/internal/core"
)

func testDaemon(t *testing.T) *Daemon {
	t.Helper()
	proj := &core.ProjectConfig{
		Name:   "t1",
		Target: core.Target{Package: "com.acme.bank"},
		Scope:  core.Scope{Mode: core.ScopeSelfAttest, AllowPackages: []string{"com.acme.bank"}},
		Device: "emulator-5554",
	}
	d, err := New(proj, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestSubmitNonGatedActionResolvesImmediately(t *testing.T) {
	d := testDaemon(t)
	ran := false
	res := d.Submit(context.Background(), core.GatedAction{
		Capabilities: []string{"device.read"},
		Target:       "com.acme.bank",
		Run:          func() error { ran = true; return nil },
	})
	if res.Pending {
		t.Fatalf("non-gated action must not be Pending, got %+v", res)
	}
	if res.Err != nil {
		t.Fatalf("want no error, got %v", res.Err)
	}
	if !ran {
		t.Fatal("Run should have executed")
	}
}

func TestSubmitGatedActionReturnsPendingWithApprovalID(t *testing.T) {
	d := testDaemon(t)
	ran := make(chan struct{})
	res := d.Submit(context.Background(), core.GatedAction{
		Actor:        core.ActorAgent,
		Capabilities: []string{"device.wide.cert"},
		Target:       "device:emulator-5554",
		Title:        "install test CA",
		Run:          func() error { close(ran); return nil },
	})
	if !res.Pending {
		t.Fatalf("gated action must be Pending, got %+v", res)
	}
	if res.ApprovalID == "" {
		t.Fatal("want a non-empty approval_id")
	}
	if status, found := waitForCheckApproval(t, d, res.ApprovalID); !found || status != "pending" {
		t.Fatalf("want status=pending before Resolve, got status=%q found=%v", status, found)
	}
	select {
	case <-ran:
		t.Fatal("Run must not execute before Resolve")
	case <-time.After(50 * time.Millisecond):
	}

	if !d.Resolve(res.ApprovalID, core.DecisionAllow) {
		t.Fatal("Resolve should find the pending approval")
	}
	select {
	case <-ran:
	case <-time.After(2 * time.Second):
		t.Fatal("Run should execute shortly after Resolve(allow)")
	}
	if status, found := waitForStatus(t, d, res.ApprovalID, "allow"); !found || status != "allow" {
		t.Fatalf("want status=allow after Resolve, got status=%q found=%v", status, found)
	}
}

func TestCheckApprovalUnknownIDNotFound(t *testing.T) {
	d := testDaemon(t)
	if _, found := d.CheckApproval("not-a-real-id"); found {
		t.Fatal("want found=false for an unknown approval_id")
	}
}

// waitForCheckApproval/waitForStatus poll CheckApproval briefly: the ledger
// updates from its own Bus subscription, asynchronously from Submit/Resolve
// returning.
func waitForCheckApproval(t *testing.T, d *Daemon, id string) (string, bool) {
	return waitForStatus(t, d, id, "pending")
}

func waitForStatus(t *testing.T, d *Daemon, id, want string) (string, bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if status, found := d.CheckApproval(id); found && status == want {
			return status, found
		}
		time.Sleep(5 * time.Millisecond)
	}
	return d.CheckApproval(id)
}

func TestResolveDenyBlocksRun(t *testing.T) {
	d := testDaemon(t)
	ran := false
	res := d.Submit(context.Background(), core.GatedAction{
		Capabilities: []string{"device.wide.proxy"},
		Target:       "device:emulator-5554",
		Run:          func() error { ran = true; return nil },
	})
	if !res.Pending {
		t.Fatalf("want Pending, got %+v", res)
	}

	// Submit doesn't give us the eventual error directly (it already
	// returned once Pending was known) - subscribe to confirm action.done
	// never reports success, by watching for approval.resolved instead.
	sub := d.Bus.Subscribe()
	defer d.Bus.Unsubscribe(sub)
	d.Resolve(res.ApprovalID, core.DecisionDeny)
	deadline := time.After(2 * time.Second)
	for {
		select {
		case ev := <-sub:
			if ev.Type == "approval.resolved" {
				if ev.Fields["decision"] != core.DecisionDeny {
					t.Fatalf("want decision=deny, got %+v", ev.Fields)
				}
				if ran {
					t.Fatal("Run must not execute when denied")
				}
				return
			}
		case <-deadline:
			t.Fatal("timed out waiting for approval.resolved")
		}
	}
}

func TestResolveUnknownIDReturnsFalse(t *testing.T) {
	d := testDaemon(t)
	if d.Resolve("not-a-real-id", core.DecisionAllow) {
		t.Fatal("want false for an unknown approval_id")
	}
}
