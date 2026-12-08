package main

import (
	"archive/zip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/test/fakedevice"
)

func writeFakeApk(t *testing.T, path string, manifest []byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	w, err := zw.Create("AndroidManifest.xml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(manifest); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestScanEndToEnd exercises pm-path parsing + pull + the real static-triage
// pipeline together, with a fake Executor standing in for adb (its "pull"
// branch does what real `adb pull` would: write the file at the local path).
func TestScanEndToEnd(t *testing.T) {
	manifest, err := os.ReadFile(filepath.Join("..", "..", "test", "fixtures", "sample_AndroidManifest.xml"))
	if err != nil {
		t.Skipf("fixture not available: %v", err)
	}

	setupProjectFixture(t)
	oldProject, oldJSON := flagProject, flagJSON
	flagProject, flagJSON = "t1", true
	defer func() { flagProject, flagJSON = oldProject, oldJSON }()

	fake := &fakedevice.Scripted{Respond: func(argv []string) (string, string, error) {
		line := strings.Join(argv, " ")
		switch {
		case strings.Contains(line, "pm path"):
			return "package:/data/app/com.acme.bank-x/base.apk\n", "", nil
		case strings.Contains(line, "pull"):
			local := argv[len(argv)-1]
			writeFakeApk(t, local, manifest)
			return "1 file pulled", "", nil
		}
		return "", "", nil
	}}

	out, err := captureStdout(t, func() error {
		return runScan(fake, "com.acme.bank")
	})
	if err != nil {
		t.Fatalf("scan failed: %v, out=%s", err, out)
	}
	var env core.Envelope
	if jerr := json.Unmarshal([]byte(out), &env); jerr != nil {
		t.Fatalf("not json: %v\n%s", jerr, out)
	}
	if !env.OK || env.Command != "scan" {
		t.Fatalf("unexpected envelope: %+v", env)
	}
	data, _ := json.Marshal(env.Data)
	if !strings.Contains(string(data), `"package":"com.acme.bank"`) {
		t.Fatalf("scan data missing parsed manifest package: %s", data)
	}

	var sawPmPath, sawPull bool
	for _, c := range fake.Calls {
		line := strings.Join(c, " ")
		if strings.Contains(line, "pm path") {
			sawPmPath = true
		}
		if strings.Contains(line, "pull") {
			sawPull = true
		}
	}
	if !sawPmPath || !sawPull {
		t.Fatalf("expected pm path + pull calls, got %v", fake.Calls)
	}
}

func TestScanMissingAppExitsDevice(t *testing.T) {
	setupProjectFixture(t)
	oldProject, oldJSON := flagProject, flagJSON
	flagProject, flagJSON = "t1", true
	defer func() { flagProject, flagJSON = oldProject, oldJSON }()

	fake := &fakedevice.Scripted{Respond: func(argv []string) (string, string, error) {
		return "", "", nil // pm path returns nothing: app not installed
	}}
	_, err := captureStdout(t, func() error {
		return runScan(fake, "com.not.installed")
	})
	ee, ok := err.(*exitErr)
	if !ok || ee.code != core.ExitDevice {
		t.Fatalf("want exit %d, got %v", core.ExitDevice, err)
	}
}
