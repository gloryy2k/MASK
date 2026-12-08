package modes

import (
	"path/filepath"
	"testing"
)

func TestMemoryRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "modes_memory.json")

	m, err := LoadMemory(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Get(Key("com.acme.bank", "42", "fp1")); ok {
		t.Fatal("fresh memory should have nothing remembered")
	}

	key := Key("com.acme.bank", "42", "fp1")
	if err := m.Set(key, "frida-multi"); err != nil {
		t.Fatal(err)
	}

	reloaded, err := LoadMemory(path)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := reloaded.Get(key)
	if !ok || got != "frida-multi" {
		t.Fatalf("want remembered mode frida-multi, got %q ok=%v", got, ok)
	}
}

func TestMemoryKeyChangesWithVersionAndFingerprint(t *testing.T) {
	a := Key("com.acme.bank", "42", "fpA")
	b := Key("com.acme.bank", "43", "fpA")
	c := Key("com.acme.bank", "42", "fpB")
	if a == b || a == c || b == c {
		t.Fatalf("version/fingerprint must change the key (app update resets pinning memory): %q %q %q", a, b, c)
	}
}

func TestReorderPutsRememberedModeFirst(t *testing.T) {
	ladder := []Mode{{ID: "a"}, {ID: "b"}, {ID: "c"}}
	got := Reorder(ladder, "c")
	if len(got) != 3 || got[0].ID != "c" {
		t.Fatalf("want c first, got %+v", got)
	}
	// order of the rest is preserved
	if got[1].ID != "a" || got[2].ID != "b" {
		t.Fatalf("want remaining order preserved [a,b], got %+v", got[1:])
	}
}

func TestReorderNoopWhenNotRemembered(t *testing.T) {
	ladder := []Mode{{ID: "a"}, {ID: "b"}}
	got := Reorder(ladder, "")
	if len(got) != 2 || got[0].ID != "a" {
		t.Fatalf("empty remembered id should be a no-op, got %+v", got)
	}
}
