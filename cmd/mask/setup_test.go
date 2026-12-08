package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/test/fakedevice"
)

func emulatorFake() *fakedevice.Scripted {
	return &fakedevice.Scripted{Respond: func(argv []string) (string, string, error) {
		line := strings.Join(argv, " ")
		switch {
		case strings.Contains(line, "ro.kernel.qemu"):
			return "1", "", nil
		case strings.Contains(line, "ro.hardware"):
			return "ranchu", "", nil
		case strings.Contains(line, "ro.product.cpu.abi"):
			return "x86_64", "", nil
		case strings.Contains(line, "ro.build.version.sdk"):
			return "35", "", nil
		}
		return "", "", nil
	}}
}

func setupProjectFixture(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("HOME", tmp)
	proj := &core.ProjectConfig{
		SchemaVersion: core.ProjectSchemaVersion, Name: "t1",
		Target: core.Target{Package: "com.acme.bank"},
		Scope:  core.Scope{Mode: core.ScopeSelfAttest, AllowPackages: []string{"com.acme.bank"}, AllowDevices: []string{"emulator-5554"}},
		Device: "emulator-5554",
	}
	dir, err := core.ProjectDir("t1")
	if err != nil {
		t.Fatal(err)
	}
	if err := proj.Save(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

func genTestPEM(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mask-test-ca"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ca.pem")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestSetupPlanTouchesNothingAndMatchesExecArgv is the §10 invariant 1 test
// for `setup`: --plan must not call the device at all, and the argv it shows
// for the gated cert step must be byte-identical to what gets approved/run.
func TestSetupPlanTouchesNothingAndMatchesExecArgv(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not in PATH")
	}
	setupProjectFixture(t)
	oldProject, oldJSON, oldPlan := flagProject, flagJSON, flagPlan
	flagProject, flagJSON, flagPlan = "t1", true, true
	defer func() { flagProject, flagJSON, flagPlan = oldProject, oldJSON, oldPlan }()

	pem := genTestPEM(t)
	planFake := emulatorFake()
	out, err := captureStdout(t, func() error {
		return runSetup(planFake, setupOpts{caCertPath: pem, proxyAddr: "10.0.2.2:8080", fridaPort: 41111})
	})
	if err != nil {
		t.Fatalf("--plan should not error: %v, out=%s", err, out)
	}
	if len(planFake.Calls) != 0 {
		t.Fatalf("--plan must not touch the device, but got calls: %v", planFake.Calls)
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
	if !plan.DryRun || len(plan.Steps) == 0 {
		t.Fatalf("unexpected plan: %+v", plan)
	}

	// Now actually run it (approved) and compare argv for every gated step.
	execFake := emulatorFake()
	flagPlan = false
	_, err = captureStdout(t, func() error {
		return runSetup(execFake, setupOpts{caCertPath: pem, proxyAddr: "10.0.2.2:8080", fridaPort: 41111, approve: true})
	})
	if err != nil {
		if ee, ok := err.(*exitErr); !ok || ee.code != core.ExitPartial {
			t.Fatalf("exec run failed: %v", err)
		}
	}

	var gatedPlanArgv [][]string
	for _, s := range plan.Steps {
		if s.Gated {
			gatedPlanArgv = append(gatedPlanArgv, s.Argv)
		}
	}
	if len(gatedPlanArgv) != 4 { // remount, push, chmod, proxy-set
		t.Fatalf("want 4 gated steps in plan, got %d: %+v", len(gatedPlanArgv), gatedPlanArgv)
	}
	for i, want := range gatedPlanArgv {
		wj, _ := json.Marshal(want)
		found := false
		for _, c := range execFake.Calls {
			cj, _ := json.Marshal(c)
			if string(cj) == string(wj) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("step %d: --plan argv %s was not among the argv actually exec'd: %v", i, wj, execFake.Calls)
		}
	}
}

func TestSetupDeniesCertWithoutApprove(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not in PATH")
	}
	dir := setupProjectFixture(t)
	oldProject, oldJSON := flagProject, flagJSON
	flagProject, flagJSON = "t1", true
	defer func() { flagProject, flagJSON = oldProject, oldJSON }()

	pem := genTestPEM(t)
	out, err := captureStdout(t, func() error {
		return runSetup(emulatorFake(), setupOpts{caCertPath: pem, approve: false})
	})
	ee, ok := err.(*exitErr)
	if !ok || ee.code != core.ExitDenied {
		t.Fatalf("want exit %d (denied), got %v, out=%s", core.ExitDenied, err, out)
	}
	var env core.Envelope
	if jerr := json.Unmarshal([]byte(out), &env); jerr != nil {
		t.Fatalf("not json: %v\n%s", jerr, out)
	}
	if env.OK {
		t.Fatalf("envelope should be ok=false, got %+v", env)
	}

	// Default-deny must mean nothing was persisted as installed.
	proj, _, err := core.LoadProject("t1")
	if err != nil {
		t.Fatal(err)
	}
	if proj.LastSetup.CertHash != "" {
		t.Fatalf("cert must not be recorded as installed when denied: %+v", proj.LastSetup)
	}
	_ = dir
}

// failTransport fails any real HTTP request — used to prove a code path
// makes no network call without needing a live listener.
type failTransport struct{}

func (failTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("test: unexpected network call")
}

// TestSetupWithoutFridaVersionNeverCallsNetwork guards binmgr.Download's
// auto-fetch (cmd/mask/setup.go): setupOpts{} built directly (as every test
// here does, skipping cobra's --frida-version default) must never reach the
// network even though --frida-server-bin is also empty.
func TestSetupWithoutFridaVersionNeverCallsNetwork(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not in PATH")
	}
	setupProjectFixture(t)
	oldProject, oldJSON := flagProject, flagJSON
	flagProject, flagJSON = "t1", true
	defer func() { flagProject, flagJSON = oldProject, oldJSON }()

	oldClient := http.DefaultClient
	http.DefaultClient = &http.Client{Transport: failTransport{}}
	defer func() { http.DefaultClient = oldClient }()

	pem := genTestPEM(t)
	_, err := captureStdout(t, func() error {
		return runSetup(emulatorFake(), setupOpts{caCertPath: pem, approve: true})
	})
	if ee, ok := err.(*exitErr); ok && ee.code == 1 {
		t.Fatalf("setup errored, possibly from an attempted network call: %v", err)
	}
}

func TestSetupApprovedThenTeardownReverts(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not in PATH")
	}
	setupProjectFixture(t)
	oldProject, oldJSON, oldDevice := flagProject, flagJSON, flagDevice
	flagProject, flagJSON = "t1", true
	defer func() { flagProject, flagJSON, flagDevice = oldProject, oldJSON, oldDevice }()

	pem := genTestPEM(t)
	fake := emulatorFake()
	out, err := captureStdout(t, func() error {
		return runSetup(fake, setupOpts{caCertPath: pem, proxyAddr: "10.0.2.2:8080", approve: true})
	})
	ee, ok := err.(*exitErr)
	if !ok || ee.code != core.ExitPartial {
		// Partial is expected: frida-server bring-up and pin-free verify are
		// not implemented yet in W3 (no --frida-server-bin, no real device).
		t.Fatalf("want exit %d (partial), got %v, out=%s", core.ExitPartial, err, out)
	}

	// Gate must have actually run the gated steps: remount, push, chmod, proxy set.
	joined := func(argv []string) string { return strings.Join(argv, " ") }
	var sawPush, sawProxy bool
	for _, c := range fake.Calls {
		if strings.Contains(joined(c), "push") && strings.Contains(joined(c), pem) {
			sawPush = true
		}
		if strings.Contains(joined(c), "http_proxy 10.0.2.2:8080") {
			sawProxy = true
		}
	}
	if !sawPush {
		t.Fatalf("approved cert install should have pushed the cert, calls=%v", fake.Calls)
	}
	if !sawProxy {
		t.Fatalf("approved proxy should have been set, calls=%v", fake.Calls)
	}

	proj, dir, err := core.LoadProject("t1")
	if err != nil {
		t.Fatal(err)
	}
	if proj.LastSetup.CertHash == "" || proj.LastSetup.ProxyAddr == "" {
		t.Fatalf("setup state should be persisted for teardown: %+v", proj.LastSetup)
	}

	// Now teardown with revert flags + approve: must undo both, and record it.
	_, err = captureStdout(t, func() error {
		return runTeardown(fake, teardownOpts{revertCert: true, revertProxy: true, approve: true})
	})
	if err != nil {
		t.Fatalf("teardown failed: %v", err)
	}
	var sawRm, sawProxyOff bool
	for _, c := range fake.Calls {
		if strings.Contains(joined(c), "rm -f") {
			sawRm = true
		}
		if strings.Contains(joined(c), "http_proxy :0") {
			sawProxyOff = true
		}
	}
	if !sawRm || !sawProxyOff {
		t.Fatalf("teardown should have removed cert and cleared proxy, calls=%v", fake.Calls)
	}

	proj2, _, err := core.LoadProject("t1")
	if err != nil {
		t.Fatal(err)
	}
	if proj2.LastSetup.CertHash != "" || proj2.LastSetup.ProxyAddr != "" {
		t.Fatalf("teardown should clear persisted setup state: %+v", proj2.LastSetup)
	}
	_ = dir
}
