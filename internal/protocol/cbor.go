// The definite length CBOR data which passkey devices are required to send

package protocol

import (
	"encoding/binary"
	"errors"
	"math"
	"unicode/utf8"
)

// cborMaxDepth is the deepest nesting of arrays and maps accepted
const cborMaxDepth = 8

// The major types of CBOR values, held in the top three bits of the first byte
const (
	majorUnsigned = 0
	majorNegative = 1
	majorBytes    = 2
	majorText     = 3
	majorArray    = 4
	majorMap      = 5
	majorSimple   = 7
)

// errCBOR is returned for data which is not valid CBOR, or uses an encoding we do not accept
var errCBOR = errors.New("cbor: invalid data")

// cborDecode reads one value (int64, []byte, string, bool, nil, []any or map[any]any) and returns it with the data after it
func cborDecode(data []byte) (any, []byte, error) {
	return cborValue(data, 0)
}

// cborDecodeAll reads one value which must use all of data
func cborDecodeAll(data []byte) (any, error) {
	value, rest, err := cborValue(data, 0)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, errCBOR
	}
	return value, nil
}

// cborValue reads one value nested at this depth
func cborValue(data []byte, depth int) (any, []byte, error) {
	if depth > cborMaxDepth || len(data) == 0 {
		return nil, nil, errCBOR
	}

	major := data[0] >> 5
	info := data[0] & 0x1F
	data = data[1:]

	if major == majorSimple {
		return cborSimple(info, data)
	}

	// The argument is the value of an integer, or the length of the value which follows
	arg, data, err := cborArgument(info, data)
	if err != nil {
		return nil, nil, err
	}

	switch major {
	case majorUnsigned:
		if arg > math.MaxInt64 {
			return nil, nil, errCBOR
		}
		return int64(arg), data, nil

	case majorNegative:
		if arg > math.MaxInt64 {
			return nil, nil, errCBOR
		}
		return -1 - int64(arg), data, nil

	case majorBytes:
		if arg > uint64(len(data)) {
			return nil, nil, errCBOR
		}
		value := make([]byte, arg)
		copy(value, data[:arg])
		return value, data[arg:], nil

	case majorText:
		if arg > uint64(len(data)) || !utf8.Valid(data[:arg]) {
			return nil, nil, errCBOR
		}
		return string(data[:arg]), data[arg:], nil

	case majorArray:
		// Every entry takes at least one byte, so a longer count cannot be valid
		if arg > uint64(len(data)) {
			return nil, nil, errCBOR
		}
		list := make([]any, 0, arg)
		for i := uint64(0); i < arg; i++ {
			var entry any
			entry, data, err = cborValue(data, depth+1)
			if err != nil {
				return nil, nil, err
			}
			list = append(list, entry)
		}
		return list, data, nil

	case majorMap:
		if arg > uint64(len(data))/2 {
			return nil, nil, errCBOR
		}
		entries := make(map[any]any, arg)
		for i := uint64(0); i < arg; i++ {
			var key, value any
			key, data, err = cborValue(data, depth+1)
			if err != nil {
				return nil, nil, err
			}
			switch key.(type) {
			case int64, string:
			default:
				return nil, nil, errCBOR
			}
			_, duplicate := entries[key]
			if duplicate {
				return nil, nil, errCBOR
			}
			value, data, err = cborValue(data, depth+1)
			if err != nil {
				return nil, nil, err
			}
			entries[key] = value
		}
		return entries, data, nil
	}

	// Tags are refused, as nothing a device sends holds one
	return nil, nil, errCBOR
}

// argument reads the number held in or after the first byte of a value
func cborArgument(info byte, data []byte) (uint64, []byte, error) {
	switch {
	case info < 24:
		return uint64(info), data, nil
	case info == 24:
		if len(data) < 1 {
			return 0, nil, errCBOR
		}
		return uint64(data[0]), data[1:], nil
	case info == 25:
		if len(data) < 2 {
			return 0, nil, errCBOR
		}
		return uint64(binary.BigEndian.Uint16(data)), data[2:], nil
	case info == 26:
		if len(data) < 4 {
			return 0, nil, errCBOR
		}
		return uint64(binary.BigEndian.Uint32(data)), data[4:], nil
	case info == 27:
		if len(data) < 8 {
			return 0, nil, errCBOR
		}
		return binary.BigEndian.Uint64(data), data[8:], nil
	}

	// Indefinite lengths and reserved values are refused
	return 0, nil, errCBOR
}

// cborSimple reads a boolean or null. Floats are refused, as nothing a device sends holds one.
func cborSimple(info byte, data []byte) (any, []byte, error) {
	switch info {
	case 20:
		return false, data, nil
	case 21:
		return true, data, nil
	case 22, 23:
		return nil, data, nil
	}
	return nil, nil, errCBOR
}
