package scan

import "bytes"

// Hardening is `mask scan`'s RASP/Play-Integrity signal (CONTRACTS §9).
// v0.1 never promises a bypass (PLAN.md §6.2) — this only reports what it
// honestly detects, via substring markers in the raw dex bytes.
//
// shortcut: treats classes.dex as an opaque byte blob and substring-searches
// it (a "strings" grep), instead of parsing the dex string pool properly.
// Real, cheap, but can both miss obfuscated/encrypted strings and false-
// positive on coincidental byte sequences. Upgrade to real dex string-pool
// parsing if false positive/negative rate matters in practice.
type Hardening struct {
	RASP          *string `json:"rasp"`
	PlayIntegrity string  `json:"play_integrity,omitempty"` // "" | "called"
}

var raspMarkers = map[string]string{
	"com/promon/":      "promon",
	"com/appdome/":     "appdome",
	"dexguard":         "dexguard",
	"com/zimperium/":   "zimperium",
	"com/guardsquare/": "guardsquare",
	"shamiko":          "shamiko-aware", // app itself checking for Shamiko/anti-root-hide
}

// DetectHardening scans raw dex bytes for RASP vendor and Play Integrity markers.
func DetectHardening(dex []byte) Hardening {
	h := Hardening{}
	lower := bytes.ToLower(dex)
	if bytes.Contains(lower, []byte("com/google/android/play/core/integrity")) ||
		bytes.Contains(lower, []byte("integritymanager")) {
		h.PlayIntegrity = "called"
	}
	for marker, vendor := range raspMarkers {
		if bytes.Contains(lower, []byte(marker)) {
			v := vendor
			h.RASP = &v
			break
		}
	}
	return h
}
