package scan

import "strings"

// Framework is `mask scan`'s framework-detection result (CONTRACTS §9,
// PLAN.md §6.1). v0.1 only promises coverage for Java/OkHttp (CLAUDE.md
// scope) — everything else is detected and labeled honestly, not bypassed.
type Framework struct {
	Kind     string `json:"kind"`     // java | flutter | cronet | react-native | unity | xamarin
	Coverage string `json:"coverage"` // supported | partial | unsupported
}

// DetectFramework classifies by native lib / asset name markers (PLAN.md
// §6.1 table) — cheap and real, no dex/bytecode parsing needed for this signal.
func DetectFramework(nativeLibs, assetPaths []string) Framework {
	hasLib := func(name string) bool { return containsAny(nativeLibs, name) }
	hasAsset := func(name string) bool { return containsAny(assetPaths, name) }

	switch {
	case hasLib("libflutter.so") || hasAsset("flutter_assets/"):
		return Framework{Kind: "flutter", Coverage: "unsupported"}
	case hasLib("libil2cpp.so") || hasLib("libunity.so"):
		return Framework{Kind: "unity", Coverage: "unsupported"}
	case hasAsset("assemblies/"):
		return Framework{Kind: "xamarin", Coverage: "unsupported"}
	case hasLib("libcronet.so"):
		return Framework{Kind: "cronet", Coverage: "partial"}
	case hasLib("libreactnativejni.so") || hasAsset("index.android.bundle"):
		return Framework{Kind: "react-native", Coverage: "partial"}
	default:
		return Framework{Kind: "java", Coverage: "supported"}
	}
}

func containsAny(haystack []string, substr string) bool {
	for _, h := range haystack {
		if strings.Contains(h, substr) {
			return true
		}
	}
	return false
}
