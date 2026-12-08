// Package verify implements tls-probe (CONTRACTS.md §7) — the differential,
// host-scoped, multi-signal verification that stands between the mode engine
// and ever claiming "unpinned" on a single decrypted request. This is the
// project's highest-risk piece (PLAN.md: "rủi ro #1"): it must never report
// success from one "200 OK".
package verify

// Signals are the three things tls-probe looks for per host, within
// window_sec after the operator drives the app's flow (CONTRACTS §7).
type Signals struct {
	S1Decrypt     bool `json:"s1_decrypt"`      // proxy saw a decrypted request to the host — main evidence
	S2NoPinErr    bool `json:"s2_no_pin_err"`   // no SSLPeerUnverified/javax.net.ssl.* for this PID — best-effort, absence is normal
	S3AppProgress bool `json:"s3_app_progress"` // app didn't crash, moved forward — weak, supporting only
}

// HostObservation is what was actually measured for one target host during
// one probe run (baseline or real).
type HostObservation struct {
	Host     string
	Signals  Signals
	Evidence string // path relative to the project dir, e.g. "evidence/r7-api.pcap"
}

// HostResult is tls-probe's verdict for one host (CONTRACTS §7 output).
type HostResult struct {
	Host       string  `json:"host"`
	Result     string  `json:"result"`     // "verified" | "likely" | "unknown"
	Confidence string  `json:"confidence"` // "high" | "medium" | "low"
	Signals    Signals `json:"signals"`
	Evidence   string  `json:"evidence,omitempty"`
}

// Output is the full tls-probe result (CONTRACTS §7).
type Output struct {
	Overall    string       `json:"overall"`    // "verified" | "likely" | "unknown"
	Confidence string       `json:"confidence"` // best per_host confidence
	PerHost    []HostResult `json:"per_host"`
	Note       string       `json:"note"`
}

const noteNeverInferWholeApp = "chi tuyen unpin cho host da verified; KHONG suy ra toan app"

// rank orders the three outcomes worst-to-best, for picking both a single
// host's result and the overall result across hosts.
var rank = map[string]int{"unknown": 0, "likely": 1, "verified": 2}

// hostVerdict applies CONTRACTS §7's fixed confidence rule to one host.
// baselineDecrypted is whether the SAME host already showed s1_decrypt in
// the baseline (no-unpin) run — "Differential: so với baseline — host đích ở
// baseline phải KHÔNG s1_decrypt... delta mới tính": without that delta,
// a decrypt here only ever counts as "likely", never "verified".
func hostVerdict(o HostObservation, baselineDecrypted bool) HostResult {
	r := HostResult{Host: o.Host, Signals: o.Signals, Evidence: o.Evidence}
	switch {
	case o.Signals.S1Decrypt && (o.Signals.S2NoPinErr || o.Signals.S3AppProgress) && !baselineDecrypted:
		r.Result, r.Confidence = "verified", "high"
	case o.Signals.S1Decrypt:
		r.Result, r.Confidence = "likely", "medium"
	default:
		// Host never called, OR called but still rejected our cert — tls-probe
		// can't tell those apart from the proxy side alone, and CONTRACTS is
		// explicit this must never read as a failure claim either way.
		r.Result, r.Confidence = "unknown", "low"
	}
	return r
}

// Evaluate computes tls-probe's output for one real (post-unpin) run, given
// what was observed per host and which hosts already decrypted in baseline.
// baselineDecrypted may be nil (treated as "no host decrypted in baseline").
func Evaluate(observations []HostObservation, baselineDecrypted map[string]bool) Output {
	out := Output{Overall: "unknown", Confidence: "low", Note: noteNeverInferWholeApp}
	for _, o := range observations {
		hr := hostVerdict(o, baselineDecrypted[o.Host])
		out.PerHost = append(out.PerHost, hr)
		if rank[hr.Result] > rank[out.Overall] {
			out.Overall = hr.Result
			out.Confidence = hr.Confidence
		}
	}
	return out
}

// BaselineDecryptedHosts extracts the "already decrypted without unpin" set
// from a baseline run's own observations, for feeding into Evaluate on the
// real run.
func BaselineDecryptedHosts(baseline []HostObservation) map[string]bool {
	out := make(map[string]bool, len(baseline))
	for _, o := range baseline {
		if o.Signals.S1Decrypt {
			out[o.Host] = true
		}
	}
	return out
}
