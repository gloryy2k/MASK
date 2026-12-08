package modes

import (
	"fmt"
	"strconv"
)

// Target is where frida's CLI should connect for a run — the local TCP port
// binmgr forwarded to frida-server on the device (CONTRACTS/CLAUDE.md:
// frida-server binds 127.0.0.1 on a random port, adb-forwarded).
type Target struct {
	Host string
	Port int
}

// BuildArgv builds the exact frida CLI argv for running mode against pkg.
//
// Uses "-H host:port", never "-U": the W0 hardware spike found that frida's
// "-U" (USB/adb) transport assumes frida-server listens on the default port
// 27042 for the spawn/attach injection handshake specifically (basic RPCs
// like listing processes work fine over "-U" regardless of port, but
// spawning/attaching does not) — confirmed on a real device with frida
// 16.4.1 AND 17.17.0 (adbd log: `failed to connect to socket 'tcp:27042':
// Connection refused`). CLAUDE.md requires frida-server on a random,
// non-27042 port, which makes "-U" unusable for this; "-H" against the
// adb-forwarded port is the one invocation that satisfies both at once.
//
// Attach uses "-p <pid>", not "-n <name>": frida matches "-n" against a
// human-readable display name (as shown by `frida-ps`), not the package id,
// which the caller won't reliably know in advance — a pid from `adb shell
// pidof <pkg>` is unambiguous.
func BuildArgv(fridaBin string, target Target, m *Module, mode Mode, pkg string, pid int) ([]string, error) {
	argv := []string{fridaBin, "-H", fmt.Sprintf("%s:%d", target.Host, target.Port)}
	for _, p := range m.ScriptPaths(mode) {
		argv = append(argv, "-l", p)
	}
	switch mode.Launch {
	case "spawn":
		argv = append(argv, "-f", pkg)
	case "attach":
		if pid <= 0 {
			return nil, fmt.Errorf("modes: mode %s needs launch=attach but no pid given", mode.ID)
		}
		argv = append(argv, "-p", strconv.Itoa(pid))
	default:
		return nil, fmt.Errorf("modes: mode %s has unknown launch %q (want spawn|attach)", mode.ID, mode.Launch)
	}
	return argv, nil
}
