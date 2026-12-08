package verify

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestReadFlowLogParsesJSONLines(t *testing.T) {
	data := `{"host":"api.acme.com","decrypted":true,"ts":"2026-12-08T14:22:07Z"}
{"host":"auth.acme.com","decrypted":false,"pin_error":true,"ts":"2026-12-08T14:22:08Z"}
`
	events, err := ReadFlowLog(strings.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].Host != "api.acme.com" || !events[0].Decrypted {
		t.Fatalf("got %+v", events)
	}
	if !events[1].PinError {
		t.Fatalf("got %+v", events[1])
	}
}

func TestReadFlowLogSkipsBlankLines(t *testing.T) {
	data := "{\"host\":\"a\",\"decrypted\":true}\n\n{\"host\":\"b\",\"decrypted\":false}\n"
	events, err := ReadFlowLog(strings.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("want 2 events (blank line skipped), got %d: %+v", len(events), events)
	}
}

func TestReadFlowLogRejectsMalformedLine(t *testing.T) {
	if _, err := ReadFlowLog(strings.NewReader("not json\n")); err == nil {
		t.Fatal("want error on malformed line")
	}
}

// TestReadFlowLogParsesMitmproxyAddonOutput locks in interop with
// tools/mitmproxy/flow_addon.py's actual field names/shape (request,
// response, and tls_failed_client events for one host).
func TestReadFlowLogParsesMitmproxyAddonOutput(t *testing.T) {
	data := `{"host": "api.acme.com", "decrypted": true, "method": "POST", "path": "/login", "req_bytes": 42, "ts": "2026-12-08T14:22:07Z"}
{"host": "api.acme.com", "decrypted": true, "status": 200, "resp_bytes": 512, "tls": "TLSv1.3", "ts": "2026-12-08T14:22:07Z"}
{"host": "auth.acme.com", "decrypted": false, "pin_error": true, "ts": "2026-12-08T14:22:08Z"}
`
	events, err := ReadFlowLog(strings.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 {
		t.Fatalf("got %d events: %+v", len(events), events)
	}
	src := FlowLogSource{Events: events}
	sig, err := src.Observe(context.Background(), "api.acme.com", 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !sig.S1Decrypt || !sig.S2NoPinErr {
		t.Fatalf("got %+v", sig)
	}
}

func TestFlowLogSourceFoldsEventsPerHost(t *testing.T) {
	src := FlowLogSource{Events: []FlowEvent{
		{Host: "api.acme.com", Decrypted: true, Progress: true},
		{Host: "api.acme.com", Decrypted: true}, // second connection, same host
		{Host: "auth.acme.com", Decrypted: false, PinError: true},
	}}

	sig, err := src.Observe(context.Background(), "api.acme.com", 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !sig.S1Decrypt || !sig.S3AppProgress || !sig.S2NoPinErr {
		t.Fatalf("want s1+s2+s3 all true for api.acme.com, got %+v", sig)
	}

	sig2, err := src.Observe(context.Background(), "auth.acme.com", 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if sig2.S1Decrypt || sig2.S2NoPinErr {
		t.Fatalf("want s1 false and s2 false (pin error seen) for auth.acme.com, got %+v", sig2)
	}
}

func TestFlowLogSourceUnobservedHostIsAllFalseExceptS2(t *testing.T) {
	src := FlowLogSource{Events: []FlowEvent{{Host: "other.host", Decrypted: true}}}
	sig, err := src.Observe(context.Background(), "never-called.host", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// s2 defaults true (absence of s2 is normal, CONTRACTS §7) even though
	// the host was never called at all — Evaluate still reports "unknown"
	// for it because s1 is false, matching CONTRACTS' "host không gọi → unknown".
	if sig.S1Decrypt || !sig.S2NoPinErr {
		t.Fatalf("got %+v", sig)
	}
}
