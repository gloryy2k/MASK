package binmgr

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/test/fakedevice"
)

func TestAssetName(t *testing.T) {
	cases := []struct {
		abi, version, want string
		wantErr            bool
	}{
		{"x86_64", "16.4.1", "frida-server-16.4.1-android-x86_64.xz", false},
		{"arm64-v8a", "16.4.1", "frida-server-16.4.1-android-arm64.xz", false},
		{"mips", "16.4.1", "", true},
	}
	for _, c := range cases {
		got, err := AssetName(c.version, c.abi)
		if c.wantErr {
			if err == nil {
				t.Fatalf("abi %q: want error, got %q", c.abi, got)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Fatalf("abi %q: want %q, got %q err %v", c.abi, c.want, got, err)
		}
	}
}

// TestPlanArgvSinglePath mirrors core's invariant 1 test for binmgr's own
// steps: --plan argv must equal what's actually exec'd.
func TestPlanArgvSinglePath(t *testing.T) {
	ctx := context.Background()
	steps := Plan("emulator-5554", "/tmp/frida-server", 41000)

	dry, err := core.RunHarness(ctx, "setup", true, nil, steps...)
	if err != nil {
		t.Fatal(err)
	}
	if len(dry.Steps) != 4 {
		t.Fatalf("want 4 steps, got %d", len(dry.Steps))
	}

	fake := &fakedevice.Fake{}
	exec, err := core.RunHarness(ctx, "setup", false, func(s core.PlanStep) error {
		_, _, err := fake.Exec(ctx, s.Argv)
		return err
	}, steps...)
	if err != nil {
		t.Fatal(err)
	}
	for i := range dry.Steps {
		p, _ := json.Marshal(dry.Steps[i].Argv)
		e, _ := json.Marshal(fake.Calls[i])
		if string(p) != string(e) {
			t.Fatalf("step %d: plan argv %s != exec'd argv %s", i, p, e)
		}
		_ = exec
	}
}

func TestTeardownPlanKillsExactRemotePath(t *testing.T) {
	ctx := context.Background()
	fake := &fakedevice.Fake{}
	_, err := core.RunHarness(ctx, "teardown", false, func(s core.PlanStep) error {
		_, _, err := fake.Exec(ctx, s.Argv)
		return err
	}, TeardownPlan("emulator-5554", 41000)...)
	if err != nil {
		t.Fatal(err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("want 2 calls, got %d", len(fake.Calls))
	}
	killArgv := fake.Calls[0]
	found := false
	for _, a := range killArgv {
		if a == "pkill -f "+RemotePath {
			found = true
		}
	}
	if !found {
		t.Fatalf("kill step must target the exact RemotePath, got %v", killArgv)
	}
}
