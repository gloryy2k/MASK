package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/glory/mask/test/fakedevice"
)

// TestModeRunEmitsFlowEventsFromFlowLog closes the loop CONTRACTS §9's
// `mask run`/`mask mode` promise: traffic observed via --flow-log must show
// up as fenced `flow` events in audit.log (and so in the TUI's Traffic tab),
// not just folded into the tls-probe verdict.
func TestModeRunEmitsFlowEventsFromFlowLog(t *testing.T) {
	dir := modeProjectFixture(t, 41111)

	flowLogPath := filepath.Join(t.TempDir(), "flows.jsonl")
	flowLog := `{"host":"api.acme.com","method":"POST","path":"/login","status":200,"decrypted":true,"ts":"2026-12-08T14:22:07Z"}
{"host":"auth.acme.com","decrypted":false,"pin_error":true,"ts":"2026-12-08T14:22:08Z"}
`
	if err := os.WriteFile(flowLogPath, []byte(flowLog), 0o644); err != nil {
		t.Fatal(err)
	}

	oldProject, oldJSON, oldPlan := flagProject, flagJSON, flagPlan
	flagProject, flagJSON, flagPlan = "modet", true, false
	defer func() { flagProject, flagJSON, flagPlan = oldProject, oldJSON, oldPlan }()

	fake := &fakedevice.Scripted{}
	if _, err := captureStdout(t, func() error {
		return runMode(fake, "ssl-unpin", "com.acme.bank", modeOpts{
			mode: "auto", fridaBin: "true", modulesDir: realModulesDir(t), windowSec: 1,
			flowLog: flowLogPath, targetHosts: []string{"api.acme.com", "auth.acme.com"},
		})
	}); err != nil {
		if _, ok := err.(*exitErr); !ok {
			t.Fatal(err)
		}
	}

	raw, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var flowEvents []map[string]any
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		var ev map[string]any
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			continue
		}
		if ev["type"] == "flow" {
			flowEvents = append(flowEvents, ev)
		}
	}
	if len(flowEvents) != 2 {
		t.Fatalf("want 2 flow events in audit.log, got %d: %+v", len(flowEvents), flowEvents)
	}
	for _, ev := range flowEvents {
		if ev["origin"] != "target" || ev["trust"] != "untrusted" {
			t.Fatalf("flow event must be fenced: %+v", ev)
		}
	}
	if flowEvents[0]["host"] != "api.acme.com" || flowEvents[0]["decrypted"] != true {
		t.Fatalf("got %+v", flowEvents[0])
	}
}
