package modes

import (
	"context"
	"errors"
	"testing"

	"github.com/glory/mask/internal/verify"
)

func engineTestModule() *Module {
	return &Module{dir: ".", Modes: []Mode{
		{ID: "frida-multi", Rung: 1, Launch: "spawn"},
		{ID: "zygisk-trustmgr", Rung: 2, Launch: "attach"},
	}}
}

func TestRunLadderStopsOnFirstVerified(t *testing.T) {
	var tried []string
	in := RunInput{
		Module:   engineTestModule(),
		Ladder:   engineTestModule().Modes,
		Pkg:      "com.acme.bank",
		RunFrida: func(ctx context.Context, _ Mode, argv []string) error { return nil },
		Observe: func(ctx context.Context, m Mode) ([]verify.HostObservation, error) {
			return []verify.HostObservation{{Host: "api.acme.com", Signals: verify.Signals{S1Decrypt: true, S2NoPinErr: true}}}, nil
		},
		OnTry: func(m Mode) { tried = append(tried, m.ID) },
	}
	out, err := RunLadder(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if out.ModeUsed != "frida-multi" || out.Verify.Overall != "verified" {
		t.Fatalf("want frida-multi verified, got %+v", out)
	}
	if len(tried) != 1 {
		t.Fatalf("must not climb past a verified result, tried %v", tried)
	}
}

func TestRunLadderClimbsOnUnknown(t *testing.T) {
	var tried []string
	in := RunInput{
		Module:     engineTestModule(),
		Ladder:     engineTestModule().Modes,
		Pkg:        "com.acme.bank",
		ResolvePID: func(ctx context.Context) (int, error) { return 1234, nil },
		RunFrida:   func(ctx context.Context, _ Mode, argv []string) error { return nil },
		Observe: func(ctx context.Context, m Mode) ([]verify.HostObservation, error) {
			return []verify.HostObservation{{Host: "api.acme.com", Signals: verify.Signals{}}}, nil // s1 false -> unknown
		},
		OnTry: func(m Mode) { tried = append(tried, m.ID) },
	}
	out, err := RunLadder(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if out.Verify.Overall != "unknown" {
		t.Fatalf("want unknown after exhausting ladder, got %+v", out)
	}
	if len(tried) != 2 {
		t.Fatalf("want both rungs tried when verify stays unknown, tried %v", tried)
	}
}

func TestRunLadderClimbsWhenRunFridaErrors(t *testing.T) {
	calls := 0
	in := RunInput{
		Module:     engineTestModule(),
		Ladder:     engineTestModule().Modes,
		Pkg:        "com.acme.bank",
		ResolvePID: func(ctx context.Context) (int, error) { return 1234, nil },
		RunFrida: func(ctx context.Context, _ Mode, argv []string) error {
			calls++
			return errors.New("frida: boom")
		},
	}
	out, err := RunLadder(context.Background(), in)
	if err == nil {
		t.Fatal("want the last rung's error surfaced once every rung has failed to even run")
	}
	if calls != 2 {
		t.Fatalf("a failed injection must still climb to the next rung, calls=%d", calls)
	}
	if out.Verify.Overall != "unknown" {
		t.Fatalf("got %+v", out)
	}
}

func TestRunLadderAttachWithoutResolvePIDErrors(t *testing.T) {
	in := RunInput{
		Module:   engineTestModule(),
		Ladder:   []Mode{{ID: "zygisk-trustmgr", Launch: "attach"}},
		Pkg:      "com.acme.bank",
		RunFrida: func(ctx context.Context, _ Mode, argv []string) error { return nil },
	}
	if _, err := RunLadder(context.Background(), in); err == nil {
		t.Fatal("want error when an attach mode has no ResolvePID")
	}
}

func TestRunLadderNoObserveStaysUnknown(t *testing.T) {
	in := RunInput{
		Module:   engineTestModule(),
		Ladder:   []Mode{{ID: "frida-multi", Rung: 1, Launch: "spawn"}},
		Pkg:      "com.acme.bank",
		RunFrida: func(ctx context.Context, _ Mode, argv []string) error { return nil },
		// Observe left nil: driven_by human not wired up yet is a normal
		// v0.1 state, not an error — must not crash, must report unknown.
	}
	out, err := RunLadder(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if out.Verify.Overall != "unknown" {
		t.Fatalf("got %+v", out)
	}
}
