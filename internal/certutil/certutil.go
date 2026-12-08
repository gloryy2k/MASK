// Package certutil computes the host-side cert hash Android's legacy system
// cert store expects as a filename ("<hash>.0"). It shells out to openssl
// rather than reimplementing OpenSSL's own legacy X509_NAME_hash_old
// canonicalization in Go.
package certutil

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"regexp"
)

var hashPattern = regexp.MustCompile(`^[0-9a-f]{8}$`)

// SubjectHashOld returns the 8 hex-digit legacy subject hash of a PEM cert
// (CONTRACTS §9 setup: cert file name on-device is "<hash>.0").
func SubjectHashOld(ctx context.Context, pemPath string) (string, error) {
	cmd := exec.CommandContext(ctx, "openssl", "x509", "-inform", "PEM", "-subject_hash_old", "-noout", "-in", pemPath)
	var out, stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("certutil: openssl subject_hash_old failed: %w: %s", err, stderr.String())
	}
	hash := firstLine(out.String())
	if !hashPattern.MatchString(hash) {
		return "", fmt.Errorf("certutil: unexpected openssl output %q", hash)
	}
	return hash, nil
}

func firstLine(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' || s[i] == '\r' {
			return s[:i]
		}
	}
	return s
}
