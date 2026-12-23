package main

import (
	"errors"
	"os"

	"github.com/glory/mask/internal/core"
)

func main() {
	cmd, err := newRootCmd().ExecuteC()
	if err == nil {
		return
	}
	var ee *exitErr
	if errors.As(err, &ee) {
		os.Exit(ee.code)
	}
	// A cobra-level error (bad/missing flag, unknown command, wrong arg
	// count) never reaches a command's own RunE, so it never goes through
	// emit() - SilenceErrors/SilenceUsage on the root command only keep
	// cobra's own text off stdout, they don't report anything in its place.
	// Without this, a typo exited 1 with zero output. CONTRACTS maps a
	// syntax error to exit 2.
	name := "mask"
	if cmd != nil {
		name = cmd.Name()
	}
	_ = emit(name, nil, nil, &core.Error{Code: "cli.bad_usage", Msg: err.Error(), Where: name}, core.ExitUsage)
	os.Exit(core.ExitUsage)
}
