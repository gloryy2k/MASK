// Package scan implements `mask scan`'s static triage (CONTRACTS §9): parse
// AndroidManifest.xml + network_security_config.xml (via internal/axml),
// detect framework/hardening, and extract candidate endpoints — all host-side
// on pulled APK files, no device mutation. Build-vs-buy: hand-built in Go,
// no dependency (PLAN.md Final Plan) — decompile/SAST stays out of scope
// (v0.2, wraps jadx/MobSF).
package scan

import (
	"strconv"

	"github.com/glory/mask/internal/axml"
)

// ManifestInfo is the "manifest" sub-object of `mask scan`'s data (CONTRACTS §9).
type ManifestInfo struct {
	Package               string   `json:"package"`
	Debuggable            bool     `json:"debuggable"`
	Cleartext             bool     `json:"cleartext"`
	Exported              []string `json:"exported"`
	Permissions           []string `json:"permissions"`
	NetworkSecurityConfig *NSCInfo `json:"network_security_config,omitempty"`
}

var exportableTags = map[string]bool{
	"activity": true, "activity-alias": true, "service": true, "receiver": true, "provider": true,
}

// ParseManifest decodes a compiled AndroidManifest.xml.
//
// shortcut: only reports a component as exported when android:exported is
// explicit. Pre-API31 Android also defaults exported=true for a component
// with an <intent-filter> and no explicit attribute; that implicit case is
// not inferred here (would need tracking intent-filter children by depth).
// Upgrade when a target app relies on the implicit default.
func ParseManifest(data []byte) (ManifestInfo, error) {
	doc, err := axml.Parse(data)
	if err != nil {
		return ManifestInfo{}, err
	}

	info := ManifestInfo{}
	targetSdk := 0

	for _, el := range doc.Elements {
		switch el.Name {
		case "manifest":
			if a, ok := el.Attr("package"); ok {
				info.Package = a.String()
			}
		case "uses-sdk":
			if a, ok := el.Attr("targetSdkVersion"); ok {
				targetSdk, _ = strconv.Atoi(a.String())
			}
		case "uses-permission", "uses-permission-sdk-23":
			if a, ok := el.Attr("name"); ok {
				info.Permissions = append(info.Permissions, a.String())
			}
		case "application":
			if a, ok := el.Attr("debuggable"); ok {
				info.Debuggable = a.Bool()
			}
			if a, ok := el.Attr("usesCleartextTraffic"); ok {
				info.Cleartext = a.Bool()
			} else {
				// Android default: cleartext allowed pre-API28, denied from API28 on.
				info.Cleartext = targetSdk != 0 && targetSdk < 28
			}
		default:
			if exportableTags[el.Name] {
				if a, ok := el.Attr("exported"); ok && a.Bool() {
					name, _ := el.Attr("name")
					info.Exported = append(info.Exported, el.Name+":"+name.String())
				}
			}
		}
	}
	return info, nil
}
