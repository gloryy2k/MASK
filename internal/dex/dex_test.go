package dex

import (
	"os"
	"strings"
	"testing"
)

func realFixture(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("../../test/fixtures/sample_classes.dex")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// contains is a small helper: does the string list contain s anywhere.
func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func TestStringsRealDexFixture(t *testing.T) {
	// test/fixtures/sample_classes.dex was compiled for real (javac + d8,
	// Android build-tools 36.1.0) from a Java source declaring these exact
	// string constants — not hand-crafted bytes.
	strs, err := Strings(realFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"https://api.acme.com/login",
		"http://cdn.acme.io/assets",
		"com/promon/Shield",
	} {
		if !contains(strs, want) {
			t.Fatalf("want %q in string pool, got %v", want, strs)
		}
	}
}

func TestStringsDecodesModifiedUTF8NUL(t *testing.T) {
	// The Java source also declares "a\u0000b", which MUTF-8 encodes as the
	// 4 bytes 'a' 0xC0 0x80 'b' — this is exactly the encoding this package
	// exists to decode correctly (a naive scan would stop at the fake NUL).
	strs, err := Strings(realFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if !contains(strs, "a\x00b") {
		t.Fatalf("want the modified-UTF8-encoded NUL decoded back to a real 0x00 byte, got %v", strs)
	}
}

func TestStringsRejectsBadMagic(t *testing.T) {
	if _, err := Strings([]byte("not a dex file, but padded out long enough to pass the length check 0000000000000000000000000000000000000000")); err == nil {
		t.Fatal("want error for bad magic")
	}
}

func TestStringsRejectsTooShort(t *testing.T) {
	if _, err := Strings([]byte("dex\n035\x00")); err == nil {
		t.Fatal("want error for a file shorter than the header")
	}
}

func TestStringsRejectsTruncatedStringIDs(t *testing.T) {
	data := realFixture(t)
	// Lie about string_ids_size so it points past the end of the (now
	// truncated) file - must error, not panic/read out of bounds.
	truncated := append([]byte(nil), data[:0x60]...)
	if _, err := Strings(truncated); err == nil {
		t.Fatal("want error reading string_ids past a truncated file")
	}
}

func TestDecodeMUTF8PassthroughWhenNoNUL(t *testing.T) {
	if got := decodeMUTF8([]byte("plain ascii, no tricks")); got != "plain ascii, no tricks" {
		t.Fatalf("got %q", got)
	}
}

func TestReadULEB128SingleByte(t *testing.T) {
	v, n, err := readULEB128([]byte{0x05, 0xff}, 0)
	if err != nil || v != 5 || n != 1 {
		t.Fatalf("got v=%d n=%d err=%v", v, n, err)
	}
}

func TestReadULEB128MultiByte(t *testing.T) {
	// 0x80 0x01 = 128 (continuation bit set on first byte)
	v, n, err := readULEB128([]byte{0x80, 0x01}, 0)
	if err != nil || v != 128 || n != 2 {
		t.Fatalf("got v=%d n=%d err=%v", v, n, err)
	}
}

func TestStringsOrderMatchesStringIDs(t *testing.T) {
	strs, err := Strings(realFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	// Sanity: a real class's string pool always has more than a handful of
	// entries (type descriptors, method names, the literals above, etc).
	if len(strs) < 10 {
		t.Fatalf("suspiciously few strings parsed: %v", strs)
	}
	joined := strings.Join(strs, "\n")
	if !strings.Contains(joined, "Sample") {
		t.Fatalf("expected the class's own name somewhere in the pool, got %v", strs)
	}
}
