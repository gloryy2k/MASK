package verify

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

// SignalSource collects Signals for one host over window. Pluggable so
// Evaluate's caller (mode engine / `mask mode`) can run against a real proxy
// log in production and a scripted fake in tests — the same seam pattern as
// device.Executor (CONTRACTS §10 testability requirement).
type SignalSource interface {
	Observe(ctx context.Context, host string, window time.Duration) (Signals, error)
}

// FlowEvent is one line tls-probe reads from the evidence flow log: one
// decrypted-or-rejected connection attempt, host-scoped. Written in practice
// by tools/mitmproxy/flow_addon.py (`mitmdump -s tools/mitmproxy/flow_addon.py
// --set flow_log=<path>`) — W0's own session found mitmdump's default
// human-readable stdout log unreliable to scrape (buffering swallowed flow
// lines entirely under redirection, SSLKEYLOGFILE/Avast noise), so this
// reads a small addon's own JSON-lines output instead of that log.
type FlowEvent struct {
	Host      string `json:"host"`
	Decrypted bool   `json:"decrypted"` // proxy completed a TLS handshake and saw the request
	PinError  bool   `json:"pin_error"` // client rejected the proxy's cert (SSLPeerUnverified et al.)
	Progress  bool   `json:"progress"`  // app kept running / moved forward after this connection
	Timestamp string `json:"ts"`

	// The rest are optional display/report metadata (CONTRACTS §2 `flow`
	// event) — Observe()/Evaluate() never look at them, only s1/s2/s3 above.
	Method      string `json:"method,omitempty"`
	Path        string `json:"path,omitempty"`
	Status      int    `json:"status,omitempty"`
	ReqBytes    int    `json:"req_bytes,omitempty"`
	RespBytes   int    `json:"resp_bytes,omitempty"`
	TLS         string `json:"tls,omitempty"`
	EvidenceRef string `json:"evidence_ref,omitempty"`
}

// FlowLogSource reads newline-delimited FlowEvent JSON already captured for
// the whole window (CONTRACTS §7: window_sec is fixed up front, driven_by
// human) and folds every event for host into one Signals value.
type FlowLogSource struct {
	Events []FlowEvent
}

// ReadFlowLog parses a JSON-lines evidence file into memory.
func ReadFlowLog(r io.Reader) ([]FlowEvent, error) {
	var events []FlowEvent
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var e FlowEvent
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, fmt.Errorf("verify: parse flow log line: %w", err)
		}
		events = append(events, e)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("verify: read flow log: %w", err)
	}
	return events, nil
}

// Observe folds every event for host into one Signals value: s1 is true if
// any event decrypted; s2 is true unless some event showed a pin error
// (CONTRACTS §7: absent s2 is normal, never evidence of live pinning); s3 is
// true if any event showed app progress.
func (s FlowLogSource) Observe(_ context.Context, host string, _ time.Duration) (Signals, error) {
	var sig Signals
	sawPinError := false
	for _, e := range s.Events {
		if e.Host != host {
			continue
		}
		if e.Decrypted {
			sig.S1Decrypt = true
		}
		if e.PinError {
			sawPinError = true
		}
		if e.Progress {
			sig.S3AppProgress = true
		}
	}
	sig.S2NoPinErr = !sawPinError
	return sig, nil
}
