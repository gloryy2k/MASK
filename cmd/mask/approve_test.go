package main

import (
	"testing"

	"github.com/glory/mask/internal/core"
)

func approvalReqFixture() core.ApprovalRequest {
	return core.ApprovalRequest{
		ApprovalID: "ap1", Title: "cai system CA", Capabilities: []string{"device.wide.cert"},
		Target: "device:emulator-5554", Argv: []string{"adb", "-s", "emulator-5554", "remount"},
	}
}

func TestIsApprovalYes(t *testing.T) {
	yes := []string{"y\n", "Y\n", "yes\n", "YES\n", " y \n", "yes\r\n"}
	no := []string{"n\n", "no\n", "\n", "", "ye\n", "yep\n", " \n"}
	for _, in := range yes {
		if !isApprovalYes(in) {
			t.Errorf("isApprovalYes(%q) = false, want true", in)
		}
	}
	for _, in := range no {
		if isApprovalYes(in) {
			t.Errorf("isApprovalYes(%q) = true, want false (default-deny on anything but y/yes)", in)
		}
	}
}

func TestCLIApproverDeniesInJSONModeEvenOnTTY(t *testing.T) {
	oldJSON := flagJSON
	flagJSON = true
	defer func() { flagJSON = oldJSON }()

	a := cliApprover{approve: false}
	d, err := a.Approve(nil, approvalReqFixture())
	if err != nil {
		t.Fatal(err)
	}
	if d != "deny" {
		t.Fatalf("--json with no --approve must deny without prompting, got %v", d)
	}
}

func TestCLIApproverAllowsWhenPreApproved(t *testing.T) {
	a := cliApprover{approve: true}
	d, err := a.Approve(nil, approvalReqFixture())
	if err != nil {
		t.Fatal(err)
	}
	if d != "allow" {
		t.Fatalf("--approve must allow without prompting, got %v", d)
	}
}
