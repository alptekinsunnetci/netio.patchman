package passkey

import (
	"encoding/binary"
	"errors"
	"math"
)

// A small CBOR decoder (RFC 8949) for what WebAuthn sends: attestation
// objects and COSE keys. Authenticators use the CTAP2 canonical form, so
// indefinite lengths are rejected. Integers decode to int64, byte strings to
// []byte, text to string, arrays to []any, maps to map[any]any (int64 or
// string keys), simple values to bool/nil and floats to float64; tags are
// dropped.

var errCBOR = errors.New("passkey: malformed CBOR")

const maxDepth = 16

func decodeCBOR(b []byte) (any, []byte, error) { return decodeItem(b, 0) }

func decodeItem(b []byte, depth int) (any, []byte, error) {
	if depth > maxDepth || len(b) == 0 {
		return nil, nil, errCBOR
	}
	major, info := b[0]>>5, b[0]&0x1f
	b = b[1:]
	if major == 7 {
		switch info {
		case 20:
			return false, b, nil
		case 21:
			return true, b, nil
		case 22, 23:
			return nil, b, nil
		case 25:
			if len(b) < 2 {
				return nil, nil, errCBOR
			}
			return halfFloat(binary.BigEndian.Uint16(b)), b[2:], nil
		case 26:
			if len(b) < 4 {
				return nil, nil, errCBOR
			}
			return float64(math.Float32frombits(binary.BigEndian.Uint32(b))), b[4:], nil
		case 27:
			if len(b) < 8 {
				return nil, nil, errCBOR
			}
			return math.Float64frombits(binary.BigEndian.Uint64(b)), b[8:], nil
		}
		return nil, nil, errCBOR
	}
	n, b, err := argument(info, b)
	if err != nil {
		return nil, nil, err
	}
	switch major {
	case 0:
		if n > math.MaxInt64 {
			return nil, nil, errCBOR
		}
		return int64(n), b, nil
	case 1:
		if n > math.MaxInt64 {
			return nil, nil, errCBOR
		}
		return -1 - int64(n), b, nil
	case 2, 3:
		if n > uint64(len(b)) {
			return nil, nil, errCBOR
		}
		if major == 2 {
			return append([]byte(nil), b[:n]...), b[n:], nil
		}
		return string(b[:n]), b[n:], nil
	case 4:
		if n > uint64(len(b)) {
			return nil, nil, errCBOR
		}
		out := make([]any, 0, n)
		for i := uint64(0); i < n; i++ {
			var v any
			if v, b, err = decodeItem(b, depth+1); err != nil {
				return nil, nil, err
			}
			out = append(out, v)
		}
		return out, b, nil
	case 5:
		if n > uint64(len(b))/2 {
			return nil, nil, errCBOR
		}
		out := make(map[any]any, n)
		for i := uint64(0); i < n; i++ {
			var k, v any
			if k, b, err = decodeItem(b, depth+1); err != nil {
				return nil, nil, err
			}
			switch k.(type) {
			case int64, string:
			default:
				return nil, nil, errCBOR
			}
			if v, b, err = decodeItem(b, depth+1); err != nil {
				return nil, nil, err
			}
			if _, dup := out[k]; dup {
				return nil, nil, errCBOR
			}
			out[k] = v
		}
		return out, b, nil
	case 6:
		return decodeItem(b, depth+1)
	}
	return nil, nil, errCBOR
}

// argument reads the length or value that follows the initial byte.
func argument(info byte, b []byte) (uint64, []byte, error) {
	switch {
	case info < 24:
		return uint64(info), b, nil
	case info == 24 && len(b) >= 1:
		return uint64(b[0]), b[1:], nil
	case info == 25 && len(b) >= 2:
		return uint64(binary.BigEndian.Uint16(b)), b[2:], nil
	case info == 26 && len(b) >= 4:
		return uint64(binary.BigEndian.Uint32(b)), b[4:], nil
	case info == 27 && len(b) >= 8:
		return binary.BigEndian.Uint64(b), b[8:], nil
	}
	return 0, nil, errCBOR // reserved, indefinite or truncated
}

func halfFloat(h uint16) float64 {
	exp, mant := int(h>>10)&0x1f, float64(h&0x3ff)
	var v float64
	switch exp {
	case 0:
		v = math.Ldexp(mant, -24)
	case 31:
		if mant == 0 {
			v = math.Inf(1)
		} else {
			v = math.NaN()
		}
	default:
		v = math.Ldexp(mant+1024, exp-25)
	}
	if h&0x8000 != 0 {
		return -v
	}
	return v
}
