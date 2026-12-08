package scan

import (
	"fmt"
	"sort"
)

// Result is `mask scan`'s full data shape (CONTRACTS §9).
//
// Findings is left empty here on purpose: real Finding objects need the
// MASTG v2 map (internal/mastg) and the shared Finding type, both W7
// deliverables (CONTRACTS §10 week table puts "Mục 8 finding+report" at W7).
// Populating a half-shaped Finding now would just be redone there.
type Result struct {
	Apk        ApkInfo      `json:"apk"`
	Manifest   ManifestInfo `json:"manifest"`
	Endpoints  []string     `json:"endpoints"`
	Framework  Framework    `json:"framework"`
	NativeLibs []string     `json:"native_libs"`
	Hardening  Hardening    `json:"hardening"`
	Findings   []any        `json:"findings"`
}

// Run performs the whole static-triage pipeline (CONTRACTS §9 scan) on
// already-pulled, already-merged APK splits. Pulling from a device is the
// caller's job (cmd/mask/scan.go, via internal/device) — this package never
// touches a device, only local files, so it's fully unit-testable.
func Run(set ApkSet) (Result, error) {
	apk, md, err := set.Load()
	if err != nil {
		return Result{}, fmt.Errorf("scan: load apk set: %w", err)
	}
	if len(md.manifestXML) == 0 {
		return Result{}, fmt.Errorf("scan: base.apk has no AndroidManifest.xml")
	}

	manifest, err := ParseManifest(md.manifestXML)
	if err != nil {
		return Result{}, fmt.Errorf("scan: parse manifest: %w", err)
	}
	if nsc, ok := FindNetworkSecurityConfig(md.xmlResources); ok {
		manifest.NetworkSecurityConfig = nsc
	}

	var nscDomains []string
	if manifest.NetworkSecurityConfig != nil {
		for d := range manifest.NetworkSecurityConfig.CleartextPerDomain {
			nscDomains = append(nscDomains, d)
		}
	}

	return Result{
		Apk:        apk,
		Manifest:   manifest,
		Endpoints:  MergeEndpoints(ExtractEndpointsFromDex(md.dex), nscDomains),
		Framework:  DetectFramework(md.nativeLibs, md.assetPaths),
		NativeLibs: dedupe(md.nativeLibs),
		Hardening:  DetectHardening(md.dex),
		Findings:   []any{},
	}, nil
}

func dedupe(items []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, it := range items {
		if !seen[it] {
			seen[it] = true
			out = append(out, it)
		}
	}
	sort.Strings(out)
	return out
}
