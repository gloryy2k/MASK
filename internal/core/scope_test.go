package core

import "testing"

func TestScopeCheckPackageSelfAttest(t *testing.T) {
	s := Scope{Mode: ScopeSelfAttest, AllowPackages: []string{"com.acme.bank"}}

	if allowed, needsConfirm, _ := s.CheckPackage("com.acme.bank"); !allowed || needsConfirm {
		t.Fatalf("in-scope package should be allowed without confirm, got allowed=%v needsConfirm=%v", allowed, needsConfirm)
	}

	allowed, needsConfirm, reason := s.CheckPackage("com.evil.app")
	if !allowed || !needsConfirm || reason == "" {
		t.Fatalf("self-attest: out-of-scope package must stay allowed but need confirm; got allowed=%v needsConfirm=%v reason=%q", allowed, needsConfirm, reason)
	}
}

func TestScopeCheckPackageEnforced(t *testing.T) {
	s := Scope{Mode: ScopeEnforced, AllowPackages: []string{"com.acme.bank"}}
	if allowed, _, _ := s.CheckPackage("com.evil.app"); allowed {
		t.Fatal("enforced mode (v1.x) must deny out-of-scope package")
	}
	if allowed, needsConfirm, _ := s.CheckPackage("com.acme.bank"); !allowed || needsConfirm {
		t.Fatal("enforced mode: in-scope package should still be allowed without confirm")
	}
}

func TestScopeCheckDevice(t *testing.T) {
	s := Scope{Mode: ScopeSelfAttest, AllowDevices: []string{"emulator-5554"}}
	if allowed, needsConfirm, _ := s.CheckDevice("emulator-5554"); !allowed || needsConfirm {
		t.Fatal("allow-listed device should need no confirm")
	}
	if _, needsConfirm, reason := s.CheckDevice("Pixel7-ab12cd"); !needsConfirm || reason == "" {
		t.Fatal("device outside allow_devices should need confirm under self-attest")
	}
}
