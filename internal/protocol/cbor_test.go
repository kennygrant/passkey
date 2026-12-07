package protocol

import (
	"bytes"
	"reflect"
	"testing"
)

// TestCBORDecode tests the values devices send are read
func TestCBORDecode(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want any
	}{
		{"zero", []byte{0x00}, int64(0)},
		{"small int", []byte{0x17}, int64(23)},
		{"one byte int", []byte{0x18, 0xFF}, int64(255)},
		{"two byte int", []byte{0x19, 0x01, 0x00}, int64(256)},
		{"four byte int", []byte{0x1A, 0x00, 0x01, 0x00, 0x00}, int64(65536)},
		{"eight byte int", []byte{0x1B, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}, int64(1 << 32)},
		{"minus one", []byte{0x20}, int64(-1)},
		{"es256", []byte{0x26}, int64(-7)},
		{"rs256", []byte{0x39, 0x01, 0x00}, int64(-257)},
		{"bytes", []byte{0x43, 1, 2, 3}, []byte{1, 2, 3}},
		{"empty bytes", []byte{0x40}, []byte{}},
		{"text", []byte{0x64, 'n', 'o', 'n', 'e'}, "none"},
		{"array", []byte{0x82, 0x01, 0x61, 'a'}, []any{int64(1), "a"}},
		{"empty map", []byte{0xA0}, map[any]any{}},
		{"map", []byte{0xA2, 0x01, 0x02, 0x61, 'a', 0x41, 0x09}, map[any]any{int64(1): int64(2), "a": []byte{9}}},
		{"nested", []byte{0xA1, 0x61, 'a', 0x81, 0xA0}, map[any]any{"a": []any{map[any]any{}}}},
		{"false", []byte{0xF4}, false},
		{"true", []byte{0xF5}, true},
		{"null", []byte{0xF6}, nil},
	}
	for _, tt := range tests {
		got, err := cborDecodeAll(tt.data)
		if err != nil || !reflect.DeepEqual(got, tt.want) {
			t.Errorf("protocol: wrong value for:%s got:%#v want:%#v err:%v", tt.name, got, tt.want, err)
		}
	}
}

// TestCBORDecodeRest tests the data after a value is returned, so that values which follow can be read
func TestCBORDecodeRest(t *testing.T) {
	value, rest, err := cborDecode([]byte{0xA1, 0x01, 0x02, 0xFF, 0xEE})
	if err != nil || !reflect.DeepEqual(value, map[any]any{int64(1): int64(2)}) || !bytes.Equal(rest, []byte{0xFF, 0xEE}) {
		t.Errorf("protocol: wrong value or rest value:%v rest:%v err:%v", value, rest, err)
	}

	_, err = cborDecodeAll([]byte{0xA1, 0x01, 0x02, 0xFF})
	if err == nil {
		t.Errorf("protocol: data after value accepted")
	}

	// A byte string is a copy, not a view of the data
	data := []byte{0x42, 7, 8}
	value, _, _ = cborDecode(data)
	data[1] = 0
	if !bytes.Equal(value.([]byte), []byte{7, 8}) {
		t.Errorf("protocol: bytes changed with the data:%v", value)
	}
}

// TestCBORDecodeRefused tests invalid data, and encodings devices may not use, are refused
func TestCBORDecodeRefused(t *testing.T) {
	deep := bytes.Repeat([]byte{0x81}, cborMaxDepth+2)
	deep = append(deep, 0x00)

	tests := map[string][]byte{
		"empty":                  {},
		"short one byte int":     {0x18},
		"short two byte int":     {0x19, 0x01},
		"short four byte int":    {0x1A, 0x01, 0x02},
		"short eight byte int":   {0x1B, 0x01, 0x02, 0x03, 0x04},
		"int too large":          {0x1B, 0x80, 0, 0, 0, 0, 0, 0, 0},
		"negative int too large": {0x3B, 0x80, 0, 0, 0, 0, 0, 0, 0},
		"short bytes":            {0x43, 1, 2},
		"huge bytes":             {0x5B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
		"short text":             {0x64, 'n', 'o'},
		"invalid text":           {0x62, 0xFF, 0xFE},
		"short array":            {0x82, 0x01},
		"huge array":             {0x9B, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
		"short map":              {0xA1, 0x01},
		"huge map":               {0xBB, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
		"map key repeated":       {0xA2, 0x01, 0x02, 0x01, 0x03},
		"map key bytes":          {0xA1, 0x41, 0x01, 0x02},
		"map key array":          {0xA1, 0x80, 0x02},
		"indefinite bytes":       {0x5F, 0x41, 0x01, 0xFF},
		"indefinite text":        {0x7F, 0x61, 'a', 0xFF},
		"indefinite array":       {0x9F, 0x01, 0xFF},
		"indefinite map":         {0xBF, 0x01, 0x02, 0xFF},
		"reserved length":        {0x1C},
		"break":                  {0xFF},
		"simple value":           {0xF8, 0x20},
		"half float":             {0xF9, 0x3C, 0x00},
		"float":                  {0xFA, 0x3F, 0xC0, 0x00, 0x00},
		"double":                 {0xFB, 0x3F, 0xF8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
		"tag":                    {0xC1, 0x18, 0x2A},
		"nested too deep":        deep,
		"short value in array":   {0x81, 0x43, 1},
		"short value in map":     {0xA1, 0x01, 0x43, 1},
		"short key in map":       {0xA1, 0x18},
	}
	for name, data := range tests {
		value, _, err := cborDecode(data)
		if err == nil {
			t.Errorf("protocol: accepted:%s value:%#v", name, value)
		}
	}
}

// TestCBORDecodeDepth tests nesting is accepted up to the limit
func TestCBORDecodeDepth(t *testing.T) {
	data := bytes.Repeat([]byte{0x81}, cborMaxDepth)
	data = append(data, 0x00)
	_, err := cborDecodeAll(data)
	if err != nil {
		t.Errorf("protocol: nesting at the limit refused:%s", err)
	}
}

// FuzzCBORDecode tests no data makes the decoder panic, or return more data than it was given
func FuzzCBORDecode(f *testing.F) {
	f.Add([]byte{0xA3, 0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e', 0x67, 'a', 't', 't', 'S', 't', 'm', 't', 0xA0, 0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a', 0x41, 0x00})
	f.Add([]byte{0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x41, 0x01, 0x22, 0x41, 0x02})
	f.Add([]byte{0x9B, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, rest, err := cborDecode(data)
		if err == nil && len(rest) > len(data) {
			t.Errorf("protocol: more data returned than given")
		}
	})
}
