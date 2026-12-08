package axml

import (
	"os"
	"path/filepath"
	"testing"
)

// Fixtures are REAL compiled binary XML produced by `aapt2 link` (Android
// build-tools), not hand-crafted — so this test exercises the actual format,
// not a guess at it.
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	path := filepath.Join("..", "..", "test", "fixtures", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("fixture %s not available: %v", name, err)
	}
	return data
}

func TestParseSampleManifest(t *testing.T) {
	doc, err := Parse(fixture(t, "sample_AndroidManifest.xml"))
	if err != nil {
		t.Fatal(err)
	}
	root, ok := doc.Root()
	if !ok || root.Name != "manifest" {
		t.Fatalf("root element: %+v ok=%v", root, ok)
	}
	pkg, ok := root.Attr("package")
	if !ok || pkg.String() != "com.acme.bank" {
		t.Fatalf("package attr: %+v ok=%v", pkg, ok)
	}

	var perms []string
	var sawApplication bool
	var debuggable bool
	var nscPresent bool
	var exported = map[string]bool{}
	for _, el := range doc.Elements {
		switch el.Name {
		case "uses-permission":
			if a, ok := el.Attr("name"); ok {
				perms = append(perms, a.String())
			}
		case "application":
			sawApplication = true
			if a, ok := el.Attr("debuggable"); ok {
				debuggable = a.Bool()
			}
			if _, ok := el.Attr("networkSecurityConfig"); ok {
				nscPresent = true
			}
		case "activity", "service", "provider", "receiver":
			name, _ := el.Attr("name")
			if a, ok := el.Attr("exported"); ok {
				exported[name.String()] = a.Bool()
			}
		}
	}

	if !sawApplication {
		t.Fatal("no <application> element decoded")
	}
	if !debuggable {
		t.Fatal("debuggable should be true")
	}
	if !nscPresent {
		t.Fatal("networkSecurityConfig attribute should be present")
	}
	if len(perms) != 2 || perms[0] != "android.permission.INTERNET" || perms[1] != "android.permission.CAMERA" {
		t.Fatalf("permissions: %v", perms)
	}
	if exported[".MainActivity"] != true {
		t.Fatalf("MainActivity should be exported=true: %v", exported)
	}
	if exported[".InternalActivity"] != false {
		t.Fatalf("InternalActivity should be exported=false: %v", exported)
	}
	if exported[".MyService"] != true {
		t.Fatalf("MyService should be exported=true: %v", exported)
	}
}

func TestParseReleaseManifestDefaults(t *testing.T) {
	doc, err := Parse(fixture(t, "release_AndroidManifest.xml"))
	if err != nil {
		t.Fatal(err)
	}
	root, ok := doc.Root()
	if !ok || root.Name != "manifest" {
		t.Fatalf("root: %+v", root)
	}
	pkg, _ := root.Attr("package")
	if pkg.String() != "com.acme.pay" {
		t.Fatalf("package: %q", pkg.String())
	}
	for _, el := range doc.Elements {
		if el.Name == "application" {
			if _, ok := el.Attr("debuggable"); ok {
				t.Fatal("release manifest should have no debuggable attribute")
			}
			if _, ok := el.Attr("networkSecurityConfig"); ok {
				t.Fatal("release manifest should have no networkSecurityConfig attribute")
			}
		}
	}
}

// TestParseNetworkSecurityConfig: the SAME AXML decoder reads compiled
// res/xml/*.xml (CONTRACTS §9 scan: network_security_config parsing), not
// just AndroidManifest.xml — they're the same container format.
func TestParseNetworkSecurityConfig(t *testing.T) {
	doc, err := Parse(fixture(t, "sample_network_security_config.xml"))
	if err != nil {
		t.Fatal(err)
	}
	root, ok := doc.Root()
	if !ok || root.Name != "network-security-config" {
		t.Fatalf("root: %+v ok=%v", root, ok)
	}

	var cleartextDomain string
	var sawUserAnchor bool
	for _, el := range doc.Elements {
		switch el.Name {
		case "domain":
			if el.Text != "" {
				cleartextDomain = el.Text
			}
		case "certificates":
			if a, ok := el.Attr("src"); ok && a.String() == "user" {
				sawUserAnchor = true
			}
		}
	}
	if !sawUserAnchor {
		t.Fatal("trust-anchors certificates src=user should be detected")
	}
	if cleartextDomain != "cdn.acme.io" {
		t.Fatalf("domain CDATA text: %q", cleartextDomain)
	}
}
