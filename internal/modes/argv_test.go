package modes

import (
	"path/filepath"
	"strings"
	"testing"
)

func testModule(t *testing.T) *Module {
	t.Helper()
	m, err := LoadModule("../../modules/ssl-unpin")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestBuildArgvSpawnUsesHostPortNotUSB(t *testing.T) {
	m := testModule(t)
	argv, err := BuildArgv("frida", Target{Host: "127.0.0.1", Port: 45678}, m, m.Modes[0], "com.acme.bank", 0)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "-H 127.0.0.1:45678") {
		t.Fatalf("want -H 127.0.0.1:45678 (not -U), got %v", argv)
	}
	if strings.Contains(joined, "-U") {
		t.Fatalf("must never use -U (breaks on non-default frida-server port, W0 finding), got %v", argv)
	}
	if !strings.Contains(joined, "-f com.acme.bank") {
		t.Fatalf("spawn mode must pass -f <pkg>, got %v", argv)
	}
	for _, s := range m.Modes[0].Scripts {
		if !strings.Contains(joined, filepath.FromSlash(s.Path)) {
			t.Fatalf("argv missing script %s: %v", s.Path, argv)
		}
	}
}

func TestBuildArgvAttachUsesPidNotName(t *testing.T) {
	m := &Module{dir: "."}
	mode := Mode{ID: "attach-mode", Launch: "attach"}
	argv, err := BuildArgv("frida", Target{Host: "127.0.0.1", Port: 1}, m, mode, "com.acme.bank", 4242)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(argv, " "), "-p 4242") {
		t.Fatalf("attach mode must pass -p <pid>, got %v", argv)
	}
}

func TestBuildArgvAttachWithoutPidErrors(t *testing.T) {
	m := &Module{dir: "."}
	mode := Mode{ID: "attach-mode", Launch: "attach"}
	if _, err := BuildArgv("frida", Target{}, m, mode, "com.acme.bank", 0); err == nil {
		t.Fatal("want error when attach mode has no pid")
	}
}
