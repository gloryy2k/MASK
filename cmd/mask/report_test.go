package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/mastg"
)

func TestReportJSONThenMarkdownThenHTML(t *testing.T) {
	dir := setupProjectFixture(t)
	oldProject, oldJSON := flagProject, flagJSON
	flagProject = "t1"
	defer func() { flagProject, flagJSON = oldProject, oldJSON }()

	f, _ := mastg.NewFinding("MASTG-TEST-0242", "f-0001", "fail", "medium", "agent")
	if err := core.AppendFindings(dir, []mastg.Finding{f}); err != nil {
		t.Fatal(err)
	}

	flagJSON = true
	out, err := captureStdout(t, func() error { return runReport("com.acme.bank", "json") })
	if err != nil {
		t.Fatalf("report json failed: %v, out=%s", err, out)
	}
	var env core.Envelope
	if jerr := json.Unmarshal([]byte(out), &env); jerr != nil {
		t.Fatalf("not json: %v\n%s", jerr, out)
	}
	if !env.OK {
		t.Fatalf("envelope not ok: %+v", env)
	}
	dataJSON, _ := json.Marshal(env.Data)
	if !strings.Contains(string(dataJSON), "MASVS-NETWORK-2") {
		t.Fatalf("report json missing masvs summary: %s", dataJSON)
	}

	out, err = captureStdout(t, func() error { return runReport("com.acme.bank", "md") })
	if err != nil {
		t.Fatalf("report md failed: %v, out=%s", err, out)
	}
	mdPath := filepath.Join(dir, "report.md")
	content, rerr := os.ReadFile(mdPath)
	if rerr != nil {
		t.Fatalf("report.md not written: %v", rerr)
	}
	if !strings.Contains(string(content), "f-0001") {
		t.Fatalf("report.md missing finding: %s", content)
	}

	_, err = captureStdout(t, func() error { return runReport("com.acme.bank", "html") })
	if err != nil {
		t.Fatalf("report html failed: %v", err)
	}
	htmlContent, rerr := os.ReadFile(filepath.Join(dir, "report.html"))
	if rerr != nil {
		t.Fatalf("report.html not written: %v", rerr)
	}
	if !strings.Contains(string(htmlContent), "f-0001") {
		t.Fatalf("report.html missing finding: %s", htmlContent)
	}
}

func TestReportHumanModeShowsContent(t *testing.T) {
	dir := setupProjectFixture(t)
	oldProject, oldJSON := flagProject, flagJSON
	flagProject, flagJSON = "t1", false
	defer func() { flagProject, flagJSON = oldProject, oldJSON }()

	f, _ := mastg.NewFinding("MASTG-TEST-0242", "f-0001", "fail", "medium", "agent")
	if err := core.AppendFindings(dir, []mastg.Finding{f}); err != nil {
		t.Fatal(err)
	}

	out, err := captureStdout(t, func() error { return runReport("com.acme.bank", "json") })
	if err != nil {
		t.Fatalf("report json failed: %v, out=%s", err, out)
	}
	if !strings.Contains(out, "f-0001") {
		t.Fatalf("human-mode --format json must still print the report body, got: %s", out)
	}

	out, err = captureStdout(t, func() error { return runReport("com.acme.bank", "md") })
	if err != nil {
		t.Fatalf("report md failed: %v, out=%s", err, out)
	}
	if !strings.Contains(out, "report.md") {
		t.Fatalf("human-mode --format md must print the written path, got: %s", out)
	}
}

func TestReportBadFormat(t *testing.T) {
	setupProjectFixture(t)
	oldProject, oldJSON := flagProject, flagJSON
	flagProject, flagJSON = "t1", true
	defer func() { flagProject, flagJSON = oldProject, oldJSON }()

	_, err := captureStdout(t, func() error { return runReport("com.acme.bank", "pdf") })
	ee, ok := err.(*exitErr)
	if !ok || ee.code != core.ExitUsage {
		t.Fatalf("want exit %d for bad format, got %v", core.ExitUsage, err)
	}
}
