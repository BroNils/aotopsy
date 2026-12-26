package analysis

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"math"
	"strings"
	"testing"
)

func zlibCompress(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestDecodeFlutterNoticesZRoundTripAndDedup(t *testing.T) {
	raw := strings.Join([]string{
		"http",
		"dio",
		"",
		"BSD 3-Clause License text...",
		"--------------------------------------------------------------------------------",
		"flutter",
		"",
		"Copyright 2014 The Flutter Authors.",
		"--------------------------------------------------------------------------------",
		"dio",
		"",
		"Duplicate package license block.",
	}, "\n")
	deps, err := DecodeFlutterNoticesZ(zlibCompress(t, []byte(raw)))
	if err != nil {
		t.Fatalf("DecodeFlutterNoticesZ: %v", err)
	}
	want := []string{"dio", "flutter", "http"}
	if len(deps) != len(want) {
		t.Fatalf("got %d deps (%+v), want %v", len(deps), deps, want)
	}
	for i, w := range want {
		if deps[i].Name != w {
			t.Fatalf("deps[%d] = %q, want %q", i, deps[i].Name, w)
		}
	}
}

func TestDecodeFlutterNoticesZRejectsZlibBomb(t *testing.T) {
	// 33 MiB of zeros compresses to ~33 KiB — must be rejected without OOM.
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	zeros := make([]byte, 1<<20)
	for i := 0; i < 33; i++ {
		if _, err := zw.Write(zeros); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeFlutterNoticesZ(buf.Bytes()); err == nil || !strings.Contains(err.Error(), "exceeds limit") {
		t.Fatalf("expected expansion limit error on 33 MiB zlib bomb, got %v", err)
	}
}

// encodeTestStandardMessage encodes a subset of Flutter StandardMessageCodec
// values for unit testing DecodeAssetManifestBin.
func encodeTestStandardMessage(buf *bytes.Buffer, v any) {
	writeSize := func(n int) {
		switch {
		case n < 254:
			buf.WriteByte(byte(n))
		case n <= 0xffff:
			buf.WriteByte(254)
			var b [2]byte
			binary.LittleEndian.PutUint16(b[:], uint16(n))
			buf.Write(b[:])
		default:
			buf.WriteByte(255)
			var b [4]byte
			binary.LittleEndian.PutUint32(b[:], uint32(n))
			buf.Write(b[:])
		}
	}
	align := func(a int) {
		if rem := buf.Len() % a; rem != 0 {
			buf.Write(make([]byte, a-rem))
		}
	}
	switch x := v.(type) {
	case nil:
		buf.WriteByte(smcNull)
	case bool:
		if x {
			buf.WriteByte(smcTrue)
		} else {
			buf.WriteByte(smcFalse)
		}
	case float64:
		buf.WriteByte(smcFloat64)
		align(8)
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], math.Float64bits(x))
		buf.Write(b[:])
	case string:
		buf.WriteByte(smcString)
		writeSize(len(x))
		buf.WriteString(x)
	case []any:
		buf.WriteByte(smcList)
		writeSize(len(x))
		for _, item := range x {
			encodeTestStandardMessage(buf, item)
		}
	case map[string]any:
		buf.WriteByte(smcMap)
		writeSize(len(x))
		for k, val := range x {
			encodeTestStandardMessage(buf, k)
			encodeTestStandardMessage(buf, val)
		}
	default:
		panic("unsupported test StandardMessageCodec type")
	}
}

func TestDecodeAssetManifestBinRoundTrip(t *testing.T) {
	manifest := map[string]any{
		"assets/logo.png": []any{
			map[string]any{"asset": "assets/logo.png"},
			map[string]any{"asset": "assets/2.0x/logo.png", "dpr": float64(2.0)},
		},
		"assets/config.json": []any{
			map[string]any{"asset": "assets/config.json"},
		},
	}
	var buf bytes.Buffer
	encodeTestStandardMessage(&buf, manifest)

	got, err := DecodeAssetManifestBin(buf.Bytes())
	if err != nil {
		t.Fatalf("DecodeAssetManifestBin: %v", err)
	}
	want := []string{"assets/2.0x/logo.png", "assets/config.json", "assets/logo.png"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i, w := range want {
		if got[i] != w {
			t.Fatalf("got[%d] = %q, want %q", i, got[i], w)
		}
	}
}

func TestDecodeAssetManifestBinRejectsDepthBombAndTruncation(t *testing.T) {
	// 25 nested single-element lists exceed maxStandardCodecDepth (16).
	var bomb bytes.Buffer
	for i := 0; i < 25; i++ {
		bomb.WriteByte(smcList)
		bomb.WriteByte(1)
	}
	bomb.WriteByte(smcNull)
	if _, err := DecodeAssetManifestBin(bomb.Bytes()); err == nil || !strings.Contains(err.Error(), "depth") {
		t.Fatalf("expected depth error, got %v", err)
	}

	// Truncated string length.
	trunc := []byte{smcMap, 1, smcString, 10, 'a', 'b'}
	if _, err := DecodeAssetManifestBin(trunc); err == nil {
		t.Fatal("expected error on truncated StandardMessageCodec input")
	}
}

func TestDecodeAssetManifestJSON(t *testing.T) {
	raw := []byte(`{"assets/a.png":["assets/a.png","assets/3.0x/a.png"]}`)
	got, err := DecodeAssetManifestJSON(raw)
	if err != nil {
		t.Fatalf("DecodeAssetManifestJSON: %v", err)
	}
	if len(got) != 2 || got[0] != "assets/3.0x/a.png" || got[1] != "assets/a.png" {
		t.Fatalf("got %v", got)
	}
}

func TestDecodeAssetManifestBinRejectsPreAllocMapAmplification(t *testing.T) {
	// 16 nested maps each declaring 100,000 entries in only 96 bytes must fail
	// immediately with EOF without allocating ~76 MiB of map buckets.
	var payload bytes.Buffer
	for i := 0; i < 16; i++ {
		payload.WriteByte(smcMap)
		payload.WriteByte(255)
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], 100000)
		payload.Write(b[:])
	}
	if _, err := DecodeAssetManifestBin(payload.Bytes()); err == nil {
		t.Fatal("expected error on pre-allocation map amplification payload")
	}
}
