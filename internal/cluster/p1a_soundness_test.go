package cluster

import (
	"strings"
	"testing"
	"unicode/utf8"

	"aotopsy/internal/sdktest"
	"aotopsy/internal/snapshot"
)

func TestDecodeLatin1OneByteString(t *testing.T) {
	// Pure ASCII fast path.
	if got := decodeLatin1([]byte("hello_world_123")); got != "hello_world_123" {
		t.Fatalf("ASCII decodeLatin1 = %q, want hello_world_123", got)
	}
	// Non-ASCII ISO-8859-1 bytes (0x80..0xFF) must decode as Unicode code points
	// U+0080..U+00FF (SDK runtime/vm/object.h OneByteString::CharAt), producing
	// valid UTF-8 rather than raw invalid UTF-8 bytes.
	raw := []byte{'c', 'a', 'f', 0xE9, ' ', 0xA9, ' ', 0xFF}
	got := decodeLatin1(raw)
	if !utf8.ValidString(got) {
		t.Fatalf("decodeLatin1 returned invalid UTF-8: %x", []byte(got))
	}
	want := "café © ÿ"
	if got != want {
		t.Fatalf("decodeLatin1(%x) = %q, want %q", raw, got, want)
	}
}

func TestClassInfoImplementedAndAbstractBits(t *testing.T) {
	c := ClassInfo{StateBits: (1 << classImplementedBit) | (1 << classAbstractBit)}
	if !c.IsImplemented() {
		t.Fatalf("expected IsImplemented() == true for StateBits=0x%x", c.StateBits)
	}
	if !c.IsAbstract() {
		t.Fatalf("expected IsAbstract() == true for StateBits=0x%x", c.StateBits)
	}
	plain := ClassInfo{StateBits: 0}
	if plain.IsImplemented() || plain.IsAbstract() {
		t.Fatalf("expected plain ClassInfo to have IsImplemented=false and IsAbstract=false")
	}
}

// TestClassStateBitsMatchSDK verifies ConstBit(0), ImplementedBit(1), and
// AbstractBit(6) directly against Dart SDK runtime/vm/object.h across every
// supported Dart release.
func TestClassStateBitsMatchSDK(t *testing.T) {
	sdktest.SkipIfNoSDKTools(t)
	for _, tag := range snapshot.SupportedVersions() {
		tag := tag
		t.Run(tag, func(t *testing.T) {
			data, err := sdktest.SDKFileAtTag("runtime/vm/object.h", tag)
			if err != nil {
				t.Fatalf("SDKFileAtTag(runtime/vm/object.h, %s): %v", tag, err)
			}
			src := string(data)
			if strings.Contains(src, "kImplementedBit = 1") {
				if !strings.Contains(src, "kConstBit = 0") || !strings.Contains(src, "kAbstractBit = kClassLoadingPos + kClassLoadingSize") {
					t.Fatalf("SDK @%s object.h: unexpected legacy StateBits layout", tag)
				}
			} else {
				if !strings.Contains(src, "using ConstBit = BitField<uint32_t, bool>;") ||
					!strings.Contains(src, "using ImplementedBit = BitField<uint32_t, bool, ConstBit::kNextBit>;") ||
					!strings.Contains(src, "using AbstractBit = BitField<uint32_t, bool, ClassLoadingBits::kNextBit>;") {
					t.Fatalf("SDK @%s object.h: unexpected modern BitField chain for ImplementedBit/AbstractBit", tag)
				}
			}
		})
	}
}

func TestMergeRangesDeterministicTieBreak(t *testing.T) {
	stubs := []CodeRange{{RefID: -1, Index: 3, PCOffset: 0x100}}
	codes := []CodeRange{
		{RefID: 20, Index: 1, PCOffset: 0x100},
		{RefID: 10, Index: 2, PCOffset: 0x100},
		{RefID: 30, Index: 4, PCOffset: 0x140},
	}
	got1 := MergeRanges(stubs, codes)
	got2 := MergeRanges(stubs, []CodeRange{codes[2], codes[0], codes[1]})
	if len(got1) != len(got2) || len(got1) != 4 {
		t.Fatalf("unexpected merged len: %d vs %d", len(got1), len(got2))
	}
	for i := range got1 {
		if got1[i] != got2[i] {
			t.Fatalf("non-deterministic MergeRanges at %d: %+v vs %+v", i, got1[i], got2[i])
		}
	}
	// Real Code entries (RefID >= 0) must sort before stubs at identical PCOffset,
	// and all entries sharing PCOffset 0x100 must receive the shared span 0x40.
	if got1[0].RefID != 10 || got1[1].RefID != 20 || got1[2].RefID != -1 {
		t.Fatalf("unexpected tie-break order: %+v", got1)
	}
	for i := 0; i < 3; i++ {
		if got1[i].Size != 0x40 {
			t.Fatalf("expected shared span 0x40 for entry %d (%+v), got 0x%x", i, got1[i], got1[i].Size)
		}
	}
}
