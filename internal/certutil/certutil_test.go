package certutil

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestSubjectHashOld(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not in PATH")
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mask-test-ca"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
		KeyUsage:     x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	pemPath := filepath.Join(dir, "ca.pem")
	f, err := os.Create(pemPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		t.Fatal(err)
	}
	f.Close()

	hash, err := SubjectHashOld(context.Background(), pemPath)
	if err != nil {
		t.Fatal(err)
	}
	if !hashPattern.MatchString(hash) {
		t.Fatalf("want 8 hex chars, got %q", hash)
	}

	// Deterministic: same cert, same hash every time.
	hash2, err := SubjectHashOld(context.Background(), pemPath)
	if err != nil {
		t.Fatal(err)
	}
	if hash != hash2 {
		t.Fatalf("hash not deterministic: %q != %q", hash, hash2)
	}
}

func TestSubjectHashOldRejectsGarbage(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not in PATH")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "not-a-cert.pem")
	if err := os.WriteFile(path, []byte("not a cert"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := SubjectHashOld(context.Background(), path); err == nil {
		t.Fatal("want error for garbage input")
	}
}
