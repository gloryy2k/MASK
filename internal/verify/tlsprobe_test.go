package verify

import "testing"

// TestContractsExample mirrors the exact example in CONTRACTS.md §7.
func TestContractsExample(t *testing.T) {
	obs := []HostObservation{
		{Host: "api.acme.com", Signals: Signals{S1Decrypt: true, S2NoPinErr: true, S3AppProgress: true}, Evidence: "evidence/r7-api.pcap"},
		{Host: "auth.acme.com", Signals: Signals{S1Decrypt: false}},
	}
	out := Evaluate(obs, nil)
	if out.Overall != "verified" || out.Confidence != "high" {
		t.Fatalf("want overall verified/high, got %+v", out)
	}
	if out.PerHost[0].Result != "verified" || out.PerHost[0].Confidence != "high" {
		t.Fatalf("want api.acme.com verified/high, got %+v", out.PerHost[0])
	}
	if out.PerHost[1].Result != "unknown" {
		t.Fatalf("want auth.acme.com unknown (not observed), got %+v", out.PerHost[1])
	}
}

func TestVerifiedNeedsS1PlusS2OrS3(t *testing.T) {
	cases := []struct {
		name string
		sig  Signals
		want string
	}{
		{"s1+s2", Signals{S1Decrypt: true, S2NoPinErr: true}, "verified"},
		{"s1+s3", Signals{S1Decrypt: true, S3AppProgress: true}, "verified"},
		{"s1 alone", Signals{S1Decrypt: true}, "likely"},
		{"nothing", Signals{}, "unknown"},
		{"s2/s3 alone, no s1", Signals{S2NoPinErr: true, S3AppProgress: true}, "unknown"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := Evaluate([]HostObservation{{Host: "h", Signals: c.sig}}, nil)
			if out.PerHost[0].Result != c.want {
				t.Fatalf("want %s, got %+v", c.want, out.PerHost[0])
			}
		})
	}
}

func TestBaselineAlreadyDecryptedCapsAtLikely(t *testing.T) {
	// CONTRACTS §7: "host đích ở baseline phải KHÔNG s1_decrypt... delta mới
	// tính" — if baseline already saw this host decrypt, a decrypt in the
	// real run proves nothing about unpin, so it must never reach "verified".
	obs := []HostObservation{
		{Host: "h", Signals: Signals{S1Decrypt: true, S2NoPinErr: true, S3AppProgress: true}},
	}
	out := Evaluate(obs, map[string]bool{"h": true})
	if out.PerHost[0].Result != "likely" {
		t.Fatalf("want likely when baseline already decrypted this host, got %+v", out.PerHost[0])
	}
}

func TestOverallIsBestAcrossHosts(t *testing.T) {
	obs := []HostObservation{
		{Host: "unknown-host", Signals: Signals{}},
		{Host: "likely-host", Signals: Signals{S1Decrypt: true}},
		{Host: "verified-host", Signals: Signals{S1Decrypt: true, S2NoPinErr: true}},
	}
	out := Evaluate(obs, nil)
	if out.Overall != "verified" {
		t.Fatalf("overall should be verified when at least one host is, got %+v", out)
	}
}

func TestOverallUnknownWhenNoHostObserved(t *testing.T) {
	obs := []HostObservation{{Host: "a", Signals: Signals{}}, {Host: "b", Signals: Signals{}}}
	out := Evaluate(obs, nil)
	if out.Overall != "unknown" {
		t.Fatalf("want overall unknown when no host decrypted, got %+v", out)
	}
}

func TestBaselineDecryptedHostsExtraction(t *testing.T) {
	baseline := []HostObservation{
		{Host: "a", Signals: Signals{S1Decrypt: true}},
		{Host: "b", Signals: Signals{S1Decrypt: false}},
	}
	got := BaselineDecryptedHosts(baseline)
	if !got["a"] || got["b"] {
		t.Fatalf("want only 'a' marked as baseline-decrypted, got %+v", got)
	}
}

func TestNeverClaimsWholeAppInNote(t *testing.T) {
	out := Evaluate([]HostObservation{{Host: "h", Signals: Signals{S1Decrypt: true, S2NoPinErr: true}}}, nil)
	if out.Note == "" {
		t.Fatal("output must always carry the 'don't infer the whole app' disclaimer (CONTRACTS §7)")
	}
}
