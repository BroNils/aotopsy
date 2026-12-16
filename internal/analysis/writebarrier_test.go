package analysis

import (
	"math"
	"testing"

	"aotopsy/internal/naming"
	"aotopsy/internal/sdk"
)

func TestRegisterWriteBarrierWrapperEntriesUnit(t *testing.T) {
	out := SymbolNameSet{
		Names: map[uint64]string{
			0x1000:              "WriteBarrierWrappers", // isolate copy via Sizes
			0x1000 + 13*2:       "ExistingRealFunc",     // must not be clobbered
			0x2000:              "WriteBarrierWrappers", // VM copy via vmStubs.Code
			0x3000:              "WriteBarrierWrappers", // truncated size -> fail closed
			math.MaxUint64 - 16: "WriteBarrierWrappers", // near MaxUint64 -> wraparound guard
		},
		Sizes: map[uint64]uint32{
			0x1000:              144,
			0x3000:              100, // < 11*13 = 143
			math.MaxUint64 - 16: 144,
		},
		Stubs: map[uint64]bool{
			0x1000:              true,
			0x2000:              true,
			0x3000:              true,
			math.MaxUint64 - 16: true,
		},
	}
	vmStubs := []naming.VMStub{
		{VA: 0x2000, Name: "WriteBarrierWrappers", Code: make([]byte, 144)},
	}

	registerWriteBarrierWrapperEntries(&out, vmStubs, "3.9.2", false)

	// Entry 0 stays canonical WriteBarrierWrappers.
	if got := out.Names[0x1000]; got != "WriteBarrierWrappers" {
		t.Fatalf("entry 0 overwritten: %q", got)
	}
	// Entry 1 (rcx) and entry 5 (rdi) populated on both isolate and VM copies.
	if got := out.Names[0x1000+13]; got != "WriteBarrierWrapper_rcx" || !out.Stubs[0x1000+13] {
		t.Fatalf("isolate entry 1: name=%q stub=%v", got, out.Stubs[0x1000+13])
	}
	if got := out.Names[0x2000+5*13]; got != "WriteBarrierWrapper_rdi" || !out.Stubs[0x2000+5*13] {
		t.Fatalf("vm entry 5: name=%q stub=%v", got, out.Stubs[0x2000+5*13])
	}
	// Pre-existing real function at offset 2*13 must not be clobbered.
	if got := out.Names[0x1000+2*13]; got != "ExistingRealFunc" {
		t.Fatalf("existing entry clobbered: %q", got)
	}
	// Truncated range must fail closed.
	if got, ok := out.Names[0x3000+13]; ok {
		t.Fatalf("truncated stub unexpectedly populated entry 1: %q", got)
	}
	// Wraparound near MaxUint64 must not write to low addresses.
	for va, nm := range out.Names {
		if va < 0x1000 {
			t.Fatalf("wraparound wrote low VA 0x%x = %q", va, nm)
		}
	}
}

func TestWriteBarrierWrapperEntriesF038(t *testing.T) {
	requireCompleteCorpus(t)
	cases := []struct {
		sample    string
		dartVer   string
		isARM64   bool
		wantStep  uint64
		wantRegs  int
		wantBases int
	}{
		{"dart-2.13.0-prenn-arm64.so", "2.13.0", true, 32, 19, 2},
		{"dart-2.17.6-arm64.so", "2.17.6", true, 32, 20, 2},
		{"dart-3.9.2-arm64.so", "3.9.2", true, 32, 20, 2},
		{"dart-3.9.2-x64.so", "3.9.2", false, 13, 11, 2},
		{"dart-3.13.0-x64.so", "3.13.0", false, 13, 11, 1},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.sample, func(t *testing.T) {
			ctx, err := LoadContext(corpusSample(t, tc.sample))
			if err != nil {
				t.Fatalf("LoadContext: %v", err)
			}
			defer func() { _ = ctx.Close() }()

			step, regNames, ok := sdk.WriteBarrierWrapperEntries(tc.dartVer, tc.isARM64)
			if !ok || step != tc.wantStep || len(regNames) != tc.wantRegs {
				t.Fatalf("WriteBarrierWrapperEntries(%s, %v) = (%d, %d regs, %v), want (%d, %d, true)",
					tc.dartVer, tc.isARM64, step, len(regNames), ok, tc.wantStep, tc.wantRegs)
			}

			var wbBases []uint64
			for va, name := range ctx.SymbolNames {
				if name == "WriteBarrierWrappers" {
					wbBases = append(wbBases, va)
				}
			}
			if len(wbBases) != tc.wantBases {
				t.Fatalf("%s: found %d WriteBarrierWrappers bases, want %d", tc.sample, len(wbBases), tc.wantBases)
			}

			for _, base := range wbBases {
				if !ctx.StubVAs[base] {
					t.Errorf("%s: entry 0 StubVAs[0x%x] = false, want true", tc.sample, base)
				}
				for i := 1; i < len(regNames); i++ {
					va := base + uint64(i)*step
					wantName := "WriteBarrierWrapper_" + regNames[i]
					if got := ctx.SymbolNames[va]; got != wantName {
						t.Errorf("%s: SymbolNames[0x%x] (base 0x%x + %d*%d) = %q, want %q",
							tc.sample, va, base, i, step, got, wantName)
					}
					if !ctx.StubVAs[va] {
						t.Errorf("%s: StubVAs[0x%x] = false, want true", tc.sample, va)
					}
				}
			}
		})
	}
}
