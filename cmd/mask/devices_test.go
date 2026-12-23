package main

import (
	"context"
	"strings"
	"testing"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/test/fakedevice"
)

func devicesFake() *fakedevice.Scripted {
	return &fakedevice.Scripted{Respond: func(argv []string) (string, string, error) {
		line := strings.Join(argv, " ")
		if strings.Contains(line, "adb devices") {
			return "List of devices attached\nemulator-5554\tdevice\n", "", nil
		}
		return "", "", nil
	}}
}

func TestDevicesCoreListsProbedDevices(t *testing.T) {
	env, caps, code := devicesCore(context.Background(), devicesFake(), "")
	if code != core.ExitOK {
		t.Fatalf("want ExitOK, got %d (%+v)", code, env)
	}
	if len(caps) != 1 || caps[0].Serial != "emulator-5554" {
		t.Fatalf("want one probed device emulator-5554, got %+v", caps)
	}
	if !env.OK {
		t.Fatalf("want envelope ok=true, got %+v", env)
	}
}

func TestDevicesCoreFilterToUnknownSerialIsNoneFound(t *testing.T) {
	_, caps, code := devicesCore(context.Background(), devicesFake(), "does-not-exist")
	if code != core.ExitDevice {
		t.Fatalf("want ExitDevice, got %d", code)
	}
	if caps != nil {
		t.Fatalf("want no caps on none_found, got %+v", caps)
	}
}
