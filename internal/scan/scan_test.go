package scan

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "test", "fixtures", name))
	if err != nil {
		t.Skipf("fixture %s not available: %v", name, err)
	}
	return data
}

// buildFakeApk writes a real zip (not a real signed APK, but a real zip
// container — archive/zip is stdlib, no need to fake that part) with the
// real AXML fixtures plus synthetic native-lib/dex entries, for an
// end-to-end test of the whole scan.Run pipeline.
func buildFakeApk(t *testing.T, path string, manifest, nsc []byte, libs []string, dex []byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)

	write := func(name string, data []byte) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	write("AndroidManifest.xml", manifest)
	if nsc != nil {
		write("res/xml/network_security_config.xml", nsc)
	}
	for _, lib := range libs {
		write(lib, []byte("fake-so-content"))
	}
	if dex != nil {
		write("classes.dex", dex)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRunFullPipelineJavaApp(t *testing.T) {
	manifest := fixture(t, "sample_AndroidManifest.xml")
	nsc := fixture(t, "sample_network_security_config.xml")
	// A real dex file (javac + d8, Android build-tools 36.1.0) declaring
	// https://api.acme.com/login, a RASP marker (com/promon/Shield) and a
	// Play Integrity marker as actual string constants — internal/dex now
	// parses the real string pool, so a byte-soup fake no longer parses.
	dex := fixture(t, "sample_classes.dex")

	dir := t.TempDir()
	base := filepath.Join(dir, "base.apk")
	buildFakeApk(t, base, manifest, nsc, nil, dex)

	result, err := Run(ApkSet{BasePath: base, SplitPaths: []string{base}})
	if err != nil {
		t.Fatal(err)
	}

	if result.Apk.SHA256 == "" || result.Apk.Size == 0 {
		t.Fatalf("apk info: %+v", result.Apk)
	}
	if result.Manifest.Package != "com.acme.bank" || !result.Manifest.Debuggable {
		t.Fatalf("manifest: %+v", result.Manifest)
	}
	if result.Manifest.NetworkSecurityConfig == nil || !result.Manifest.NetworkSecurityConfig.Present {
		t.Fatalf("NSC should be found via res/xml scan: %+v", result.Manifest)
	}
	if !result.Manifest.NetworkSecurityConfig.TrustUserAnchors {
		t.Fatal("trust_user_anchors should be true (certificates src=user)")
	}
	if result.Framework.Kind != "java" || result.Framework.Coverage != "supported" {
		t.Fatalf("framework: %+v", result.Framework)
	}
	if result.Hardening.PlayIntegrity != "called" {
		t.Fatalf("play integrity should be detected: %+v", result.Hardening)
	}
	found := false
	for _, e := range result.Endpoints {
		if e == "api.acme.com" {
			found = true
		}
	}
	if !found {
		t.Fatalf("endpoints should include api.acme.com from dex literal: %v", result.Endpoints)
	}
	foundNSCDomain := false
	for _, e := range result.Endpoints {
		if e == "cdn.acme.io" {
			foundNSCDomain = true
		}
	}
	if !foundNSCDomain {
		t.Fatalf("endpoints should also include NSC domain cdn.acme.io: %v", result.Endpoints)
	}

	if len(result.Findings) != 1 || result.Findings[0].MastgTest != "MASTG-TEST-0242" || result.Findings[0].Status != "fail" {
		t.Fatalf("NSC with no pin-set should fail MASTG-TEST-0242: %+v", result.Findings)
	}
}

func TestRunDetectsFlutterByNativeLib(t *testing.T) {
	manifest := fixture(t, "release_AndroidManifest.xml")
	dir := t.TempDir()
	base := filepath.Join(dir, "base.apk")
	split := filepath.Join(dir, "split_config.arm64_v8a.apk")
	buildFakeApk(t, base, manifest, nil, nil, nil)
	buildFakeApk(t, split, manifest, nil, []string{"lib/arm64-v8a/libflutter.so"}, nil)

	result, err := Run(ApkSet{BasePath: base, SplitPaths: []string{base, split}})
	if err != nil {
		t.Fatal(err)
	}
	if result.Framework.Kind != "flutter" || result.Framework.Coverage != "unsupported" {
		t.Fatalf("flutter should be detected from the ABI split's native lib: %+v", result.Framework)
	}
	if len(result.NativeLibs) != 1 || result.NativeLibs[0] != "lib/arm64-v8a/libflutter.so" {
		t.Fatalf("native_libs: %v", result.NativeLibs)
	}
	if result.Manifest.NetworkSecurityConfig != nil {
		t.Fatalf("release manifest has no NSC xml resource, should stay nil: %+v", result.Manifest.NetworkSecurityConfig)
	}
}
