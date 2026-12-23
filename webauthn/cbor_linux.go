package webauthn

import (
	"encoding/binary"
	"errors"
)

// The part of CBOR that CTAP2 uses: integers, byte and text strings, arrays,
// maps and booleans, all with definite lengths.

// cmap is a map to encode. Its pairs must already be in CTAP2 canonical order.
type cmap []pair

type pair struct{ key, value any }

func appendHead(b []byte, major byte, n uint64) []byte {
	major <<= 5
	switch {
	case n < 24:
		return append(b, major|byte(n))
	case n <= 0xff:
		return append(b, major|24, byte(n))
	case n <= 0xffff:
		return binary.BigEndian.AppendUint16(append(b, major|25), uint16(n))
	case n <= 0xffffffff:
		return binary.BigEndian.AppendUint32(append(b, major|26), uint32(n))
	}
	return binary.BigEndian.AppendUint64(append(b, major|27), n)
}

// appendCBOR encodes v. It panics on a type it does not know.
func appendCBOR(b []byte, v any) []byte {
	switch v := v.(type) {
	case int:
		if v < 0 {
			return appendHead(b, 1, uint64(-1-v))
		}
		return appendHead(b, 0, uint64(v))
	case []byte:
		return append(appendHead(b, 2, uint64(len(v))), v...)
	case string:
		return append(appendHead(b, 3, uint64(len(v))), v...)
	case []any:
		b = appendHead(b, 4, uint64(len(v)))
		for _, e := range v {
			b = appendCBOR(b, e)
		}
		return b
	case cmap:
		b = appendHead(b, 5, uint64(len(v)))
		for _, p := range v {
			b = appendCBOR(appendCBOR(b, p.key), p.value)
		}
		return b
	case bool:
		if v {
			return append(b, 0xf5)
		}
		return append(b, 0xf4)
	}
	panic("webauthn: cannot encode type")
}

var errCBOR = errors.New("webauthn: malformed reply from the security key")

// decodeCBOR reads one value. Integers are int64 and maps map[any]any.
func decodeCBOR(b []byte, depth int) (v any, rest []byte, err error) {
	if len(b) == 0 || depth > 8 {
		return nil, nil, errCBOR
	}
	major, info := b[0]>>5, b[0]&0x1f
	b = b[1:]
	n := uint64(info)
	if info >= 24 {
		if info > 27 || len(b) < 1<<(info-24) {
			return nil, nil, errCBOR
		}
		n = 0
		for _, c := range b[:1<<(info-24)] {
			n = n<<8 | uint64(c)
		}
		b = b[1<<(info-24):]
	}
	// No value or count can exceed what is left to read.
	if major >= 2 && major <= 5 && n > uint64(len(b)) || major < 2 && n > 1<<62 {
		return nil, nil, errCBOR
	}
	switch major {
	case 0:
		return int64(n), b, nil
	case 1:
		return -1 - int64(n), b, nil
	case 2:
		return b[:n:n], b[n:], nil
	case 3:
		return string(b[:n]), b[n:], nil
	case 4:
		a := make([]any, 0, n)
		for range n {
			var e any
			if e, b, err = decodeCBOR(b, depth+1); err != nil {
				return nil, nil, err
			}
			a = append(a, e)
		}
		return a, b, nil
	case 5:
		m := make(map[any]any, n)
		for range n {
			var k, e any
			if k, b, err = decodeCBOR(b, depth+1); err != nil {
				return nil, nil, err
			}
			switch k.(type) {
			case int64, string:
			default:
				return nil, nil, errCBOR
			}
			if e, b, err = decodeCBOR(b, depth+1); err != nil {
				return nil, nil, err
			}
			m[k] = e
		}
		return m, b, nil
	case 7:
		switch info {
		case 20, 21:
			return info == 21, b, nil
		case 22:
			return nil, b, nil
		}
	}
	return nil, nil, errCBOR
}
