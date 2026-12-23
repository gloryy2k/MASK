package scan

import (
	"strings"

	"github.com/glory/mask/internal/dex"
)

// Hardening is `mask scan`'s RASP/Play-Integrity signal (CONTRACTS §9).
// v0.1 never promises a bypass (PLAN.md §6.2) — this only reports what it
// honestly detects, via markers found in each dex file's real string pool
// (internal/dex) — e.g. a vendor's package name shows up there whether it
// was referenced as a type descriptor ("Lcom/promon/Shield;") or a plain
// string literal, since dex stores both in the same table. A dex file that
// fails to parse is skipped, same as ExtractEndpointsFromDex.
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

// DetectHardening scans each dex file's string pool for RASP vendor and Play
// Integrity markers.
func DetectHardening(dexFiles [][]byte) Hardening {
	h := Hardening{}
	for _, data := range dexFiles {
		strs, err := dex.Strings(data)
		if err != nil {
			continue
		}
		for _, s := range strs {
			lower := strings.ToLower(s)
			if h.PlayIntegrity == "" &&
				(strings.Contains(lower, "com/google/android/play/core/integrity") ||
					strings.Contains(lower, "integritymanager")) {
				h.PlayIntegrity = "called"
			}
			if h.RASP == nil {
				for marker, vendor := range raspMarkers {
					if strings.Contains(lower, marker) {
						v := vendor
						h.RASP = &v
						break
					}
				}
			}
		}
	}
	return h
}
