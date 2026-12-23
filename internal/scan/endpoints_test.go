package scan

import "testing"

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func TestExtractEndpointsFromDexSkipsCorruptFile(t *testing.T) {
	real := fixture(t, "sample_classes.dex")
	hosts := ExtractEndpointsFromDex([][]byte{real, []byte("not a dex at all")})
	if !contains(hosts, "api.acme.com") || !contains(hosts, "cdn.acme.io") {
		t.Fatalf("want both real hosts despite a corrupt second entry, got %v", hosts)
	}
}

func TestExtractEndpointsFromDexEmptyInput(t *testing.T) {
	if hosts := ExtractEndpointsFromDex(nil); hosts != nil {
		t.Fatalf("want nil for no dex files, got %v", hosts)
	}
}

func TestDetectHardeningSkipsCorruptFile(t *testing.T) {
	real := fixture(t, "sample_classes.dex")
	h := DetectHardening([][]byte{[]byte("garbage"), real})
	if h.RASP == nil || *h.RASP != "promon" {
		t.Fatalf("want promon detected despite a corrupt first entry, got %+v", h)
	}
	if h.PlayIntegrity != "called" {
		t.Fatalf("want play integrity detected, got %+v", h)
	}
}

func TestDetectHardeningNoMarkersFound(t *testing.T) {
	h := DetectHardening(nil)
	if h.RASP != nil || h.PlayIntegrity != "" {
		t.Fatalf("want zero-value hardening for no dex files, got %+v", h)
	}
}
