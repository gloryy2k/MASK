package device

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
)

// RealExecutor runs argv as an actual OS process (adb/su/frida CLI). This is
// the only place MASK shells out to touch a real device.
type RealExecutor struct{}

func (RealExecutor) Exec(ctx context.Context, argv []string) (string, string, error) {
	if len(argv) == 0 {
		return "", "", errors.New("device: empty argv")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}
