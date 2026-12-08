package safety

// hints maps MASK's OWN error codes to pre-written guidance. Error.Hint must
// always come from here (or a literal in MASK's code), never target
// stdout/stderr echoed verbatim (CONTRACTS §2/§10 invariant 2) — Hint's
// signature makes that structurally true: there is no parameter through
// which caller- or target-supplied text could end up in the returned string.
var hints = map[string]string{
	"unpin.pin_active":              "pinning van active o rung nay; mode engine se tu leo rung tiep theo ladder",
	"frida.version_mismatch":        "frida client va frida-server lech version; binmgr se tai lai server khop abi",
	"setup.real_device_unsupported": "v0.1 chi ho tro cai cert tren emulator (remount); may thuc can module/bind-mount (follow-on)",
}

// Hint looks up MASK's own canned guidance for an error code. A miss returns
// "" — callers must not fall back to any caller-supplied or target-derived text.
func Hint(code string) string {
	return hints[code]
}
