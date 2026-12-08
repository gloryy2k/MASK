// Package safety implements CONTRACTS §10 invariants 2 and 3: target content
// is always fenced (capped + redacted, never mixed into a decision/hint
// channel) and nothing here can auto-follow a URL or exec a string pulled
// from that content. The second guarantee is structural, not just
// convention: see invariant_test.go, which fails the build if this package
// ever imports net/http or os/exec.
package safety

import (
	"regexp"

	"github.com/glory/mask/internal/core"
)

const maxSampleBytes = 512

// tokenLike matches long opaque values after common auth markers — cheap,
// real redaction (CONTRACTS §2 sample event: "value":"<=512B đã redact token>").
var tokenLike = regexp.MustCompile(`(?i)(authorization:\s*bearer\s+|token=|session[_-]?id=|cookie:\s*\S*=)([A-Za-z0-9_\-\.]{12,})`)

// Redact masks token-like values and caps the result to maxSampleBytes.
// originalBytes is the length BEFORE redaction/capping, for the event's
// "bytes" field (CONTRACTS §2).
func Redact(raw string) (value string, originalBytes int, truncated bool) {
	originalBytes = len(raw)
	masked := tokenLike.ReplaceAllString(raw, "${1}<redacted>")
	if len(masked) > maxSampleBytes {
		return masked[:maxSampleBytes], originalBytes, true
	}
	return masked, originalBytes, false
}

// NewSampleEvent builds a fenced `sample` event (CONTRACTS §2). Target
// content must only ever reach the bus through an event built by this
// function — never pasted into error.hint, agent.intent, or any other
// event's text fields.
func NewSampleEvent(runID, project, kind, host string, raw []byte) core.Event {
	value, origBytes, _ := Redact(string(raw))
	return core.Event{
		RunID: runID, Project: project, Type: "sample",
		Fields: map[string]any{
			"origin": "target", "trust": "untrusted",
			"kind": kind, "host": host, "bytes": origBytes,
			"redacted": true, "value": value,
		},
	}
}

// FlowMeta is one observed request's metadata (CONTRACTS §2 `flow` event) —
// never the body (that's `sample`'s job, always redacted).
type FlowMeta struct {
	Host, Method, Path  string
	Status              int
	ReqBytes, RespBytes int
	TLS                 string
	Decrypted           bool
	EvidenceRef         string
}

// NewFlowEvent builds a fenced `flow` event (CONTRACTS §2): "origin":
// "target", "trust":"untrusted" same as `sample`, because the host/path
// came from target traffic too — even though it carries no body, it stays
// in the same fence (never into error.hint/agent.intent/the command channel).
func NewFlowEvent(runID, project string, m FlowMeta) core.Event {
	return core.Event{
		RunID: runID, Project: project, Type: "flow",
		Fields: map[string]any{
			"origin": "target", "trust": "untrusted",
			"host": m.Host, "method": m.Method, "path": m.Path, "status": m.Status,
			"req_bytes": m.ReqBytes, "resp_bytes": m.RespBytes, "tls": m.TLS,
			"decrypted": m.Decrypted, "evidence_ref": m.EvidenceRef,
		},
	}
}
