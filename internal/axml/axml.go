// Package axml decodes Android's compiled binary XML (AXML) — the format
// AndroidManifest.xml and compiled res/xml/*.xml are stored in inside an APK.
// Build-vs-buy decision (PLAN.md Final Plan): static triage is hand-built in
// Go, no dependency, so this is a focused decoder (just enough to read
// elements and attributes), not a general-purpose AXML↔text converter.
package axml

import (
	"encoding/binary"
	"fmt"
	"unicode/utf16"
)

// Chunk types (frameworks/base ResourceTypes.h).
const (
	chunkStringPool     = 0x0001
	chunkXML            = 0x0003
	chunkXMLStartNS     = 0x0100
	chunkXMLEndNS       = 0x0101
	chunkXMLStartTag    = 0x0102
	chunkXMLEndTag      = 0x0103
	chunkXMLCData       = 0x0104
	chunkXMLResourceMap = 0x0180
)

// Res_value.dataType values we care about.
const (
	typeString    = 0x03
	typeIntDec    = 0x10
	typeIntHex    = 0x11
	typeIntBool   = 0x12
	typeReference = 0x01
)

const noStringRef = 0xFFFFFFFF

// Attr is one decoded element attribute, local name only (android: is the
// only namespace manifests use, so callers don't need the namespace URI).
type Attr struct {
	Name     string
	resolved string
	DataType uint8
	Data     uint32
}

// String returns the attribute's best-effort string value.
func (a Attr) String() string { return a.resolved }

// Bool returns the boolean value for a TYPE_INT_BOOLEAN attribute (android
// writes android:exported="true" etc. as a typed boolean, not a string).
func (a Attr) Bool() bool {
	if a.DataType == typeIntBool {
		return a.Data != 0
	}
	return a.resolved == "true"
}

// Element is one XML start-tag, in document order, with its depth (root = 0).
// Text holds any CDATA directly inside it (e.g. the hostname in
// <domain>cdn.acme.io</domain> — NSC domains are text content, not an attribute).
type Element struct {
	Name  string
	Depth int
	Attrs []Attr
	Text  string
}

// Attr looks up an attribute by local name.
func (e Element) Attr(name string) (Attr, bool) {
	for _, a := range e.Attrs {
		if a.Name == name {
			return a, true
		}
	}
	return Attr{}, false
}

// Document is a flat, document-order view of all start elements — enough to
// extract manifest/NSC fields without building a full DOM tree.
type Document struct {
	Elements []Element
}

// Root returns the first (outermost) element, if any.
func (d *Document) Root() (Element, bool) {
	for _, e := range d.Elements {
		if e.Depth == 0 {
			return e, true
		}
	}
	return Element{}, false
}

type reader struct {
	data []byte
	pos  int
}

func (r *reader) u16() (uint16, error) {
	if r.pos+2 > len(r.data) {
		return 0, fmt.Errorf("axml: eof reading u16 at %d", r.pos)
	}
	v := binary.LittleEndian.Uint16(r.data[r.pos:])
	r.pos += 2
	return v, nil
}

func (r *reader) u32() (uint32, error) {
	if r.pos+4 > len(r.data) {
		return 0, fmt.Errorf("axml: eof reading u32 at %d", r.pos)
	}
	v := binary.LittleEndian.Uint32(r.data[r.pos:])
	r.pos += 4
	return v, nil
}

// chunkHeader reads a ResChunk_header (type, headerSize, size) and returns
// the chunk's start offset alongside them (pos is left right after the header).
func (r *reader) chunkHeader() (typ uint16, headerSize uint16, size uint32, start int, err error) {
	start = r.pos
	if typ, err = r.u16(); err != nil {
		return
	}
	if headerSize, err = r.u16(); err != nil {
		return
	}
	if size, err = r.u32(); err != nil {
		return
	}
	return
}

// Parse decodes a whole AXML file (AndroidManifest.xml or a compiled
// res/xml/*.xml) into a flat, document-order element list.
func Parse(data []byte) (*Document, error) {
	r := &reader{data: data}
	typ, _, _, _, err := r.chunkHeader()
	if err != nil {
		return nil, err
	}
	if typ != chunkXML {
		return nil, fmt.Errorf("axml: not a binary XML chunk (type=0x%04x) — not compiled AXML?", typ)
	}

	var pool []string
	doc := &Document{}
	depth := -1 // becomes 0 at the first start-element

	for r.pos < len(data) {
		start := r.pos
		ctyp, cheader, csize, _, err := r.chunkHeader()
		if err != nil {
			break // truncated trailer: return what we decoded so far
		}
		if csize < uint32(cheader) || start+int(csize) > len(data) {
			return nil, fmt.Errorf("axml: corrupt chunk at %d (type=0x%04x size=%d)", start, ctyp, csize)
		}
		next := start + int(csize)

		switch ctyp {
		case chunkStringPool:
			pool, err = parseStringPool(data[start:next])
			if err != nil {
				return nil, err
			}

		case chunkXMLStartTag:
			el, err := parseStartTag(data[start:next], int(cheader), pool)
			if err != nil {
				return nil, err
			}
			depth++
			el.Depth = depth
			doc.Elements = append(doc.Elements, el)

		case chunkXMLEndTag:
			depth--

		case chunkXMLCData:
			if len(doc.Elements) > 0 {
				text, err := parseCData(data[start:next], int(cheader), pool)
				if err == nil {
					doc.Elements[len(doc.Elements)-1].Text += text
				}
			}

		// Namespace decls and the resource-ID map don't affect local-name
		// attribute lookup (attribute names resolve directly via the shared
		// string pool), so they're skipped rather than decoded.
		case chunkXMLStartNS, chunkXMLEndNS, chunkXMLResourceMap:
			// skip
		}

		r.pos = next
	}
	return doc, nil
}

func parseStartTag(chunk []byte, headerSize int, pool []string) (Element, error) {
	r := &reader{data: chunk, pos: headerSize + 4} // skip ns(4) — elements in a manifest are unprefixed
	nameIdx, err := r.u32()
	if err != nil {
		return Element{}, err
	}
	attributeStart, err := r.u16()
	if err != nil {
		return Element{}, err
	}
	attributeSize, err := r.u16()
	if err != nil {
		return Element{}, err
	}
	attributeCount, err := r.u16()
	if err != nil {
		return Element{}, err
	}
	// idIndex, classIndex, styleIndex: not needed.

	el := Element{Name: poolString(pool, nameIdx)}
	base := headerSize + int(attributeStart)
	for i := 0; i < int(attributeCount); i++ {
		off := base + i*int(attributeSize)
		if off+20 > len(chunk) {
			break
		}
		// ResXMLTree_attribute: ns(4) name(4) rawValue(4) typedValue{size(2) res0/dataType(2) data(4)}.
		ar := &reader{data: chunk, pos: off}
		_, _ = ar.u32() // attribute namespace: unused (android: is implicit)
		attrNameIdx, _ := ar.u32()
		rawValueIdx, _ := ar.u32()
		_, _ = ar.u16()       // Res_value.size
		res0dt, _ := ar.u16() // low byte = res0, high byte = dataType (little-endian u16)
		dataType := uint8(res0dt >> 8)
		data, _ := ar.u32()

		a := Attr{Name: poolString(pool, attrNameIdx), DataType: dataType, Data: data}
		if rawValueIdx != noStringRef {
			a.resolved = poolString(pool, rawValueIdx)
		} else {
			a.resolved = resolveTyped(dataType, data, pool)
		}
		el.Attrs = append(el.Attrs, a)
	}
	return el, nil
}

// parseCData reads a RES_XML_CDATA_TYPE chunk's text (ResXMLTree_cdataExt:
// data StringRef(4) + typedValue Res_value(8), right after the common node header).
func parseCData(chunk []byte, headerSize int, pool []string) (string, error) {
	r := &reader{data: chunk, pos: headerSize}
	dataIdx, err := r.u32()
	if err != nil {
		return "", err
	}
	if dataIdx != noStringRef {
		return poolString(pool, dataIdx), nil
	}
	return "", nil
}

func resolveTyped(dataType uint8, data uint32, pool []string) string {
	switch dataType {
	case typeIntBool:
		if data != 0 {
			return "true"
		}
		return "false"
	case typeString:
		return poolString(pool, data)
	case typeIntDec, typeIntHex:
		return fmt.Sprintf("%d", data)
	case typeReference:
		return fmt.Sprintf("@0x%08x", data)
	default:
		return ""
	}
}

func poolString(pool []string, idx uint32) string {
	if idx == noStringRef || int(idx) >= len(pool) {
		return ""
	}
	return pool[idx]
}

// parseStringPool decodes a ResStringPool chunk (UTF-8 or UTF-16).
func parseStringPool(chunk []byte) ([]string, error) {
	r := &reader{data: chunk}
	_, _, _, _, err := r.chunkHeader() // consumes the 8-byte ResChunk_header
	if err != nil {
		return nil, err
	}
	stringCount, err := r.u32()
	if err != nil {
		return nil, err
	}
	_, err = r.u32() // styleCount: unused
	if err != nil {
		return nil, err
	}
	flags, err := r.u32()
	if err != nil {
		return nil, err
	}
	stringsStart, err := r.u32()
	if err != nil {
		return nil, err
	}
	_, err = r.u32() // stylesStart: unused
	if err != nil {
		return nil, err
	}

	offsets := make([]uint32, stringCount)
	for i := range offsets {
		offsets[i], err = r.u32()
		if err != nil {
			return nil, err
		}
	}

	utf8 := flags&0x100 != 0
	out := make([]string, stringCount)
	for i, off := range offsets {
		pos := int(stringsStart) + int(off)
		if pos >= len(chunk) {
			continue
		}
		if utf8 {
			out[i] = decodeUTF8String(chunk, pos)
		} else {
			out[i] = decodeUTF16String(chunk, pos)
		}
	}
	return out, nil
}

// decodeLen reads AXML's variable-length string-length encoding (1 or 2
// units; unit is a byte for UTF-8 lengths, 2 bytes for UTF-16 lengths).
func decodeUTF8String(data []byte, pos int) string {
	// UTF-8 pool: first the UTF-16 length (unused here), then the UTF-8
	// length, both via the same 1-or-2-byte varint-ish scheme.
	_, n := decodeU8Len(data, pos)
	pos += n
	length, n := decodeU8Len(data, pos)
	pos += n
	end := pos + length
	if end > len(data) {
		end = len(data)
	}
	return string(data[pos:end])
}

func decodeU8Len(data []byte, pos int) (length, consumed int) {
	if pos >= len(data) {
		return 0, 0
	}
	b0 := data[pos]
	if b0&0x80 == 0 {
		return int(b0), 1
	}
	if pos+1 >= len(data) {
		return 0, 1
	}
	b1 := data[pos+1]
	return int(b0&0x7f)<<8 | int(b1), 2
}

func decodeUTF16String(data []byte, pos int) string {
	if pos+2 > len(data) {
		return ""
	}
	u0 := binary.LittleEndian.Uint16(data[pos:])
	n := 2
	length := int(u0)
	if u0&0x8000 != 0 {
		if pos+4 > len(data) {
			return ""
		}
		u1 := binary.LittleEndian.Uint16(data[pos+2:])
		length = int(u0&0x7fff)<<16 | int(u1)
		n = 4
	}
	start := pos + n
	end := start + length*2
	if end > len(data) {
		end = len(data)
	}
	units := make([]uint16, 0, length)
	for p := start; p+2 <= end; p += 2 {
		units = append(units, binary.LittleEndian.Uint16(data[p:]))
	}
	return string(utf16.Decode(units))
}
