package analysis

import (
	"debug/elf"
	"errors"
	"regexp"
	"sort"
	"strings"
	"testing"

	"aotopsy/internal/dartfmt"
	"aotopsy/internal/naming"
	"aotopsy/internal/samplecorpus"
	"aotopsy/internal/vmtables"
)

var (
	// Up to 2.14 the stub slot of the pair is a tagged Code reference (measured:
	// from 2.15 it is a reset entry point, so there is nothing to name).
	stubOracleSample = regexp.MustCompile(`^dart-2\.(10|12|13|14)\.0(-prenn)?-arm64\.so$`)
	stubSymbolSample = regexp.MustCompile(`^dart-2\.1[3-6]\.0-gt-(arm64|x64)\.so$`)
)

// On 2.10.0..2.14.0 the stub slot of a switchable-call pair is a tagged Code
// reference to a VM stub, and WHICH stub is known from the call itself: the
// slot paired with an UnlinkedCall is StubCode::SwitchableCallMiss, the one
// paired with a MegamorphicCache is StubCode::MegamorphicCall
// (EmitInstanceCallAOT / EmitMegamorphicInstanceCall). The pool display of that
// slot must say so. (Before the fix it printed `Subtype5TestCache` /
// `TopTypeTypeTest` on 2.12.0: the Code cluster is in image order, the name
// table was applied in emission order.)
func TestVMStubPairSlotsAreNamedByTheirStub(t *testing.T) {
	checked := 0
	for _, name := range samplecorpus.ExpectedFiles() {
		if !stubOracleSample.MatchString(name) {
			continue
		}
		path, err := samplecorpus.RequireSample(name)
		if errors.Is(err, samplecorpus.ErrNoCorpus) {
			t.Skip("no sample corpus")
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		sc, err := LoadSnapshot(path, dartfmt.Options{Mode: dartfmt.ModeBestEffort})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if sc.VMResult == nil {
			_ = sc.Close()
			continue
		}
		vmCode := map[int]bool{}
		for _, c := range sc.VMResult.Codes {
			vmCode[c.RefID] = true
		}
		poolByIndex := map[int]int{} // tagged pool index -> ref
		for _, pe := range sc.Result.Pool {
			if pe.Kind == 0 {
				poolByIndex[pe.Index] = pe.RefID
			}
		}
		kind := map[int]bool{} // call-site ref -> megamorphic
		for _, c := range sc.Result.CallSites {
			kind[c.RefID] = c.Megamorphic
		}
		for _, pe := range sc.Result.Pool {
			mega, ok := kind[pe.RefID]
			if !ok {
				continue
			}
			// The pair is {call site, stub} up to 3.9.2. Later versions reset the
			// stub slot to an entry point instead of a Code reference.
			ref, tagged := poolByIndex[pe.Index+1]
			if !tagged || !vmCode[ref] {
				continue
			}
			stub := sc.PoolDisplay[pe.Index+1]
			want := "SwitchableCallMiss"
			if mega {
				want = "MegamorphicCall"
			}
			checked++
			if stub != want {
				t.Fatalf("%s: stub slot %d of a %s pair displays %q, want %q", name, pe.Index+1,
					map[bool]string{false: "UnlinkedCall", true: "MegamorphicCache"}[mega], stub, want)
			}
		}
		_ = sc.Close()
	}
	if checked == 0 {
		t.Skip("no tagged-stub pair slots in the registered samples")
	}
}

// Ground truth: the `-gt-` builds keep their symbol table, and the VM stubs are
// `Precompiled_Stub_<Name>` FUNC symbols. In ascending address order they must be
// vmtables.VMStubNamesInImageOrder (UnknownDartCode has no symbol; isolate-only
// stubs such as AllocateClosure are not in the VM list and are skipped).
func TestVMStubOrderMatchesSymbolTable(t *testing.T) {
	ran := 0
	for _, name := range samplecorpus.ExpectedFiles() {
		if !stubSymbolSample.MatchString(name) {
			continue
		}
		path, err := samplecorpus.RequireSample(name)
		if errors.Is(err, samplecorpus.ErrNoCorpus) {
			t.Skip("no sample corpus")
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		version := strings.TrimPrefix(strings.SplitN(name, "-gt-", 2)[0], "dart-")
		f, err := elf.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		syms, err := f.Symbols()
		_ = f.Close()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		type sym struct {
			addr uint64
			name string
		}
		var stubs []sym
		for _, s := range syms {
			if elf.ST_TYPE(s.Info) == elf.STT_FUNC && strings.HasPrefix(s.Name, "Precompiled_Stub_") {
				stubs = append(stubs, sym{s.Value, strings.TrimPrefix(s.Name, "Precompiled_Stub_")})
			}
		}
		sort.Slice(stubs, func(i, j int) bool { return stubs[i].addr < stubs[j].addr })
		table := vmtables.VMStubNamesInImageOrder(version)
		inTable := map[string]bool{}
		for _, n := range table {
			inTable[n] = true
		}
		var got []string
		for _, s := range stubs {
			if inTable[s.name] {
				got = append(got, s.name)
			}
		}
		var want []string
		have := map[string]bool{}
		for _, s := range stubs {
			have[s.name] = true
		}
		for _, n := range table {
			if have[n] {
				want = append(want, n)
			}
		}
		if len(got) < len(table)-2 {
			t.Fatalf("%s: only %d of %d table names have a symbol", name, len(got), len(table))
		}
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("%s: ascending stub symbols diverge from VMStubNamesInImageOrder at %d: symbol=%q table=%q",
					name, i, got[i], want[i])
			}
		}
		ran++
	}
	if ran == 0 {
		t.Skip("no -gt- samples registered")
	}
}

// TestBuildVMStubSymbolsMatchesSymbolTable verifies that naming.BuildVMStubSymbols
// resolves every VM stub across both pre-2.16 text-offset-delta snapshots (F-037)
// and 2.16..3.12 InstructionsTable snapshots, and that every stub's VA and name
// match the unstripped ELF .symtab on all legacy -gt- builds.
func TestBuildVMStubSymbolsMatchesSymbolTable(t *testing.T) {
	checkedGT := 0
	checkedPre13 := 0
	for _, name := range samplecorpus.ExpectedFiles() {
		isGT := strings.Contains(name, "-gt-")
		isPre13 := strings.HasPrefix(name, "dart-2.10.") || strings.HasPrefix(name, "dart-2.12.")
		if !isGT && !isPre13 {
			continue
		}
		path, err := samplecorpus.RequireSample(name)
		if errors.Is(err, samplecorpus.ErrNoCorpus) {
			t.Skip("no sample corpus")
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		sc, err := LoadSnapshot(path, dartfmt.Options{Mode: dartfmt.ModeBestEffort})
		if err != nil {
			t.Fatalf("%s: LoadSnapshot: %v", name, err)
		}
		if sc.Info.UnifiedSnapshot {
			_ = sc.Close()
			continue
		}
		wantTable := vmtables.VMStubNamesInImageOrder(sc.Info.Version.DartVersion)
		stubs := naming.BuildVMStubSymbols(sc.Info, dartfmt.Options{Mode: dartfmt.ModeBestEffort})
		vmBase := sc.Info.VmInstructions.VA
		vmEnd := vmBase + uint64(len(sc.Info.VmInstructions.Data))
		_ = sc.Close()

		if len(wantTable) == 0 {
			t.Errorf("%s: VMStubNamesInImageOrder returned empty table", name)
			continue
		}
		if len(stubs) != len(wantTable) {
			t.Errorf("%s: BuildVMStubSymbols returned %d stubs, want %d", name, len(stubs), len(wantTable))
			continue
		}
		for i, s := range stubs {
			if s.Name != wantTable[i] {
				t.Errorf("%s: stub[%d] named %q, want %q", name, i, s.Name, wantTable[i])
			}
			if i > 0 && s.VA < stubs[i-1].VA {
				t.Errorf("%s: stub[%d] VA 0x%x < stub[%d] VA 0x%x", name, i, s.VA, i-1, stubs[i-1].VA)
			}
			if s.VA < vmBase || s.VA >= vmEnd {
				t.Errorf("%s: stub[%d] %q VA 0x%x outside VM instructions [0x%x, 0x%x)", name, i, s.Name, s.VA, vmBase, vmEnd)
			}
			if len(s.Code) == 0 {
				t.Errorf("%s: stub[%d] %q VA 0x%x has empty Code slice", name, i, s.Name, s.VA)
			}
		}

		if isPre13 {
			checkedPre13++
			continue
		}

		f, err := elf.Open(path)
		if err != nil {
			t.Fatalf("%s: elf.Open: %v", name, err)
		}
		syms, err := f.Symbols()
		_ = f.Close()
		if err != nil {
			t.Fatalf("%s: elf.Symbols: %v", name, err)
		}
		elfStubAt := make(map[uint64]string)
		for _, sym := range syms {
			if elf.ST_TYPE(sym.Info) != elf.STT_FUNC || sym.Value < vmBase || sym.Value >= vmEnd {
				continue
			}
			switch {
			case strings.HasPrefix(sym.Name, "Precompiled_Stub_"):
				elfStubAt[sym.Value] = strings.TrimPrefix(sym.Name, "Precompiled_Stub_")
			case strings.HasPrefix(sym.Name, "Stub_"):
				elfStubAt[sym.Value] = strings.TrimPrefix(sym.Name, "Stub_")
			case strings.HasPrefix(sym.Name, "stub "):
				elfStubAt[sym.Value] = strings.TrimPrefix(sym.Name, "stub ")
			}
		}
		matched := 0
		for _, s := range stubs {
			want, ok := elfStubAt[s.VA]
			if !ok {
				continue
			}
			if s.Name != want {
				t.Errorf("%s: VA 0x%x named %q, .symtab says %q", name, s.VA, s.Name, want)
			}
			matched++
		}
		if matched < len(wantTable)-2 {
			t.Errorf("%s: only %d/%d VM stubs matched .symtab VAs (elf had %d VM stub symbols)",
				name, matched, len(wantTable), len(elfStubAt))
		}
		checkedGT++
	}
	if !t.Failed() && (checkedGT == 0 || checkedPre13 == 0) {
		t.Fatalf("expected both -gt- and pre-2.13 samples to run (gt=%d, pre13=%d)", checkedGT, checkedPre13)
	}
}
