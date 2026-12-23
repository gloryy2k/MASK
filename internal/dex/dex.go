// Package dex reads just enough of the Dalvik executable format (dex) to get
// at its string pool — the one table CONTRACTS §9's endpoint extraction and
// RASP/Play-Integrity detection actually need (literal "http(s)://" URLs and
// vendor package-name markers both live there as string literals). Everything
// else in the format (type/proto/method/class tables, bytecode) is out of
// scope on purpose: this replaces a "grep raw bytes" shortcut with the real
// string table, not a full dex disassembler.
package dex

import (
	"bytes"
	"fmt"
)

const headerSize = 0x70 // dex header is a fixed 112 bytes in every version

// Strings parses one classes*.dex file's string_ids/string_data_item table
// and returns every string literal it declares, in string_ids order.
//
// Multidex apps ship classes.dex, classes2.dex, ... as SEPARATE valid dex
// files — call Strings once per file (CONTRACTS §9 scan must merge splits,
// but never concatenate raw dex bytes into one blob first: a second dex
// file's own header and offsets only make sense starting at its own byte 0).
func Strings(data []byte) ([]string, error) {
	if len(data) < headerSize {
		return nil, fmt.Errorf("dex: %d bytes, shorter than the %d-byte header", len(data), headerSize)
	}
	if !bytes.HasPrefix(data, []byte("dex\n")) {
		return nil, fmt.Errorf("dex: bad magic %q (not a dex file)", data[:4])
	}

	stringIDsSize := le32(data, 0x38)
	stringIDsOff := le32(data, 0x3c)

	out := make([]string, 0, stringIDsSize)
	for i := uint32(0); i < stringIDsSize; i++ {
		entryOff := stringIDsOff + i*4
		if uint64(entryOff)+4 > uint64(len(data)) {
			return nil, fmt.Errorf("dex: string_ids[%d] offset %#x out of range", i, entryOff)
		}
		dataOff := le32(data, entryOff)
		s, err := readStringDataItem(data, dataOff)
		if err != nil {
			return nil, fmt.Errorf("dex: string_data_item for string_ids[%d]: %w", i, err)
		}
		out = append(out, s)
	}
	return out, nil
}

func le32(b []byte, off uint32) uint32 {
	return uint32(b[off]) | uint32(b[off+1])<<8 | uint32(b[off+2])<<16 | uint32(b[off+3])<<24
}

// readStringDataItem reads a ULEB128 utf16_size (unused — we only need the
// byte content, not the decoded UTF-16 length) followed by MUTF-8 bytes up
// to the NUL terminator.
func readStringDataItem(b []byte, off uint32) (string, error) {
	if uint64(off) >= uint64(len(b)) {
		return "", fmt.Errorf("offset %#x out of range", off)
	}
	_, n, err := readULEB128(b, off)
	if err != nil {
		return "", err
	}
	start := off + n
	end := start
	for end < uint32(len(b)) && b[end] != 0x00 {
		end++
	}
	if end >= uint32(len(b)) {
		return "", fmt.Errorf("string_data_item at %#x has no NUL terminator", off)
	}
	return decodeMUTF8(b[start:end]), nil
}

// readULEB128 returns (value, bytes consumed, error).
func readULEB128(b []byte, off uint32) (uint32, uint32, error) {
	var result uint32
	var shift uint
	for n := uint32(0); n < 5; n++ {
		i := off + n
		if uint64(i) >= uint64(len(b)) {
			return 0, 0, fmt.Errorf("uleb128 at %#x runs past end of file", off)
		}
		byteVal := b[i]
		result |= uint32(byteVal&0x7f) << shift
		if byteVal&0x80 == 0 {
			return result, n + 1, nil
		}
		shift += 7
	}
	return 0, 0, fmt.Errorf("uleb128 at %#x longer than 5 bytes", off)
}

// decodeMUTF8 converts Modified UTF-8 to a Go string. MUTF-8 differs from
// standard UTF-8 in exactly one byte-level way that matters here: NUL is
// encoded as the two bytes 0xC0 0x80 instead of a single 0x00 (so a real NUL
// byte can only ever be the string's own terminator, never inside the data).
// Supplementary-plane characters are CESU-8 surrogate pairs instead of one
// 4-byte UTF-8 sequence, which Go's string type neither requires nor cares
// about here — this package only ever substring-matches ASCII (URLs, vendor
// markers), so passing those bytes through unmodified is correct enough.
func decodeMUTF8(b []byte) string {
	if !bytes.Contains(b, []byte{0xC0, 0x80}) {
		return string(b)
	}
	var out bytes.Buffer
	out.Grow(len(b))
	for i := 0; i < len(b); i++ {
		if i+1 < len(b) && b[i] == 0xC0 && b[i+1] == 0x80 {
			out.WriteByte(0x00)
			i++
			continue
		}
		out.WriteByte(b[i])
	}
	return out.String()
}
