package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/test/fakedevice"
)

func modeProjectFixture(t *testing.T, fridaPort int) string {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("HOME", tmp)
	proj := &core.ProjectConfig{
		SchemaVersion: core.ProjectSchemaVersion, Name: "modet",
		Target: core.Target{Package: "com.acme.bank"},
		Scope:  core.Scope{Mode: core.ScopeSelfAttest, AllowPackages: []string{"com.acme.bank"}, AllowDevices: []string{"emulator-5554"}},
		Device: "emulator-5554",
	}
	proj.LastSetup.FridaPort = fridaPort
	dir, err := core.ProjectDir("modet")
	if err != nil {
		t.Fatal(err)
	}
	if err := proj.Save(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

func realModulesDir(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(wd, "..", "..", "modules")
}

// TestModePlanTouchesNothingAndMatchesHandNotUSB covers CONTRACTS §10
// invariant 1 for `mode`, and locks in the W0 finding that the argv must
// use "-H host:port" — never "-U" (breaks on a non-default frida-server
// port, confirmed on real hardware).
func TestModePlanTouchesNothingAndMatchesHNotUSB(t *testing.T) {
	modeProjectFixture(t, 41111)
	oldProject, oldJSON, oldPlan := flagProject, flagJSON, flagPlan
	flagProject, flagJSON, flagPlan = "modet", true, true
	defer func() { flagProject, flagJSON, flagPlan = oldProject, oldJSON, oldPlan }()

	fake := &fakedevice.Scripted{}
	out, err := captureStdout(t, func() error {
		return runMode(fake, "ssl-unpin", "com.acme.bank", modeOpts{
			mode: "auto", fridaBin: "frida", modulesDir: realModulesDir(t), windowSec: 20,
		})
	})
	if err != nil {
		t.Fatalf("--plan should not error: %v, out=%s", err, out)
	}
	if len(fake.Calls) != 0 {
		t.Fatalf("--plan must not touch the device, but got calls: %v", fake.Calls)
	}
	var env core.Envelope
	if jerr := json.Unmarshal([]byte(out), &env); jerr != nil {
		t.Fatalf("not json: %v\n%s", jerr, out)
	}
	planJSON, _ := json.Marshal(env.Data)
	var plan core.Plan
	if jerr := json.Unmarshal(planJSON, &plan); jerr != nil {
		t.Fatalf("data not a Plan: %v\n%s", jerr, planJSON)
	}
	if !plan.DryRun || len(plan.Steps) != 1 {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	argv := strings.Join(plan.Steps[0].Argv, " ")
	if !strings.Contains(argv, "-H 127.0.0.1:41111") {
		t.Fatalf("want -H 127.0.0.1:41111 in argv, got %v", plan.Steps[0].Argv)
	}
	if strings.Contains(argv, "-U") {
		t.Fatalf("must never use -U, got %v", plan.Steps[0].Argv)
	}
}

// TestModeRunHumanModeShowsVerifyResult covers CONTRACTS §1's "khong tool
// nao chi ton tai o dang in text" - the tty channel without --json must
// still show mode_used/rung/verify, not just a bare "ok" line.
func TestModeRunHumanModeShowsVerifyResult(t *testing.T) {
	modeProjectFixture(t, 41111)
	oldProject, oldJSON, oldDevice := flagProject, flagJSON, flagDevice
	flagProject, flagJSON = "modet", false
	defer func() { flagProject, flagJSON, flagDevice = oldProject, oldJSON, oldDevice }()

	fake := &fakedevice.Scripted{Respond: func(argv []string) (string, string, error) { return "", "", nil }}
	out, _ := captureStdout(t, func() error {
		return runMode(fake, "ssl-unpin", "com.acme.bank", modeOpts{
			mode: "auto", fridaBin: "true", modulesDir: realModulesDir(t), windowSec: 1,
		})
	})
	if !strings.Contains(out, "module=ssl-unpin") || !strings.Contains(out, "verify=unknown") {
		t.Fatalf("human-mode output must show module/verify detail, got: %s", out)
	}
}

func TestModeMissingFridaPortErrors(t *testing.T) {
	modeProjectFixture(t, 0)
	oldProject, oldJSON := flagProject, flagJSON
	flagProject, flagJSON = "modet", true
	defer func() { flagProject, flagJSON = oldProject, oldJSON }()

	fake := &fakedevice.Scripted{}
	out, err := captureStdout(t, func() error {
		return runMode(fake, "ssl-unpin", "com.acme.bank", modeOpts{modulesDir: realModulesDir(t)})
	})
	ee, ok := err.(*exitErr)
	if !ok || ee.code != core.ExitDevice {
		t.Fatalf("want exit %d (no frida port), got %v, out=%s", core.ExitDevice, err, out)
	}
}

func TestModeUnknownModeIDErrors(t *testing.T) {
	modeProjectFixture(t, 41111)
	oldProject, oldJSON := flagProject, flagJSON
	flagProject, flagJSON = "modet", true
	defer func() { flagProject, flagJSON = oldProject, oldJSON }()

	fake := &fakedevice.Scripted{}
	out, err := captureStdout(t, func() error {
		return runMode(fake, "ssl-unpin", "com.acme.bank", modeOpts{mode: "does-not-exist", modulesDir: realModulesDir(t)})
	})
	ee, ok := err.(*exitErr)
	if !ok || ee.code != core.ExitUnsupport {
		t.Fatalf("want exit %d, got %v, out=%s", core.ExitUnsupport, err, out)
	}
}

// TestModeRunEndToEndWithFake exercises the real `mask mode` execution path
// (not --plan) against a scripted frida-server/frida-server port and a
// frida subprocess stand-in that always "succeeds" with no evidence — since
// no --flow-log is given, verify must stay unknown and exit must be
// ExitPartial (CONTRACTS §9: "Exit 0 / 5 (verify unknown/hết rung)").
func TestModeRunEndToEndNoFlowLogStaysPartial(t *testing.T) {
	modeProjectFixture(t, 41111)
	oldProject, oldJSON, oldDevice := flagProject, flagJSON, flagDevice
	flagProject, flagJSON = "modet", true
	defer func() { flagProject, flagJSON, flagDevice = oldProject, oldJSON, oldDevice }()

	fake := &fakedevice.Scripted{Respond: func(argv []string) (string, string, error) { return "", "", nil }}
	out, err := captureStdout(t, func() error {
		return runMode(fake, "ssl-unpin", "com.acme.bank", modeOpts{
			mode: "auto", fridaBin: "true", modulesDir: realModulesDir(t), windowSec: 1,
		})
	})
	ee, ok := err.(*exitErr)
	if !ok || ee.code != core.ExitPartial {
		t.Fatalf("want exit %d (partial, no evidence), got %v, out=%s", core.ExitPartial, err, out)
	}
	var env core.Envelope
	if jerr := json.Unmarshal([]byte(out), &env); jerr != nil {
		t.Fatalf("not json: %v\n%s", jerr, out)
	}
	if !env.OK {
		t.Fatalf("partial is still ok=true at the envelope level (CONTRACTS ExitPartial convention), got %+v", env)
	}
}
