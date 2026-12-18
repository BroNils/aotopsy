package analysis

import (
	"regexp"
	"sort"
	"strings"
)

// Comparing recovered names against the ELF symbol table.
//
// On a build that kept a `.symtab`, the linker already knows every function's
// Dart name. That makes it the only ground truth available to this project
// that is not its own previous output: golden files compare hashes of what we
// produced last time, so they notice a change but have no opinion on whether
// the new text is right.
//
// This is a CHECK, never a source. Recovering names without symbols is the
// whole point of the tool and production builds are stripped -- the corpus
// has symbols on one of four builds and none of the sampleapp2 ones. Nothing here
// feeds a name back into the pipeline.
//
// The two sides spell the same name differently on purpose, and those
// differences must be normalised away or the comparison is noise:
//
//	ours                              ELF                      why
//	Duration.compareTo_80             Duration.compareTo       our pcOffset suffix
//	Duration.dyn:*_210                Duration.*               ours marks the
//	                                                           dynamic-invocation
//	                                                           forwarder
//	FocusManager.get:instance_5bc     FocusManager.instance    ours marks the getter
//	_ViewState@141024595.didChange    _ViewState.didChange     ours keeps the
//	                                                           private-library mangling
//
// In each case ours carries MORE information, so the normalisation strips our
// side down to the ELF's shape rather than the reverse. The one exception is
// the private-library suffix, where the ELF is more readable and ours
// disambiguates same-named private classes from different libraries -- kept,
// and normalised away only here.

var (
	// Trailing `_<hex>` pcOffset suffix that QualifiedName appends.
	reNameSuffix = regexp.MustCompile(`_[0-9a-f]+$`)
	// Private-library mangling: `@` followed by digits.
	reLibMangle = regexp.MustCompile(`@\d+`)
	// Marker prefixes on the member part, stripped for EVERY dialect because
	// none of them survive in the symbol table.
	// Which markers survive is a property of the ELF DIALECT, so neither list
	// may be applied unconditionally. Measured on the same getter across the
	// three dialects:
	//
	//	<=2.16   Precompiled__ByteBuffer_7027147_get_lengthInBytes_257
	//	2.17-2.18 _ByteBuffer.lengthInBytes_454
	//	>=2.19    _StringBase.codeUnits
	//
	// So the oldest dialect KEEPS `get`, and the two newer ones drop it.
	//
	// memberMarkers are dropped by the scrubbed (2.17-2.18) and prose (2.19+)
	// dialects and KEPT by the assembler dialect (<=2.16). They used to be
	// stripped unconditionally, which made every accessor and dynamic
	// forwarder on the oldest dialect structurally unable to agree no matter
	// how right the name was: 1081 of 1399 disagreements on
	// dart-2.16.0-gt-arm64. See docs/findings-repo/013.
	memberMarkers = []string{"dyn:", "get:", "set:"}
	// proseMarkers are dropped ONLY by the prose dialect. `init:` marks a
	// lazy field initializer; prose drops it (`Zone.init:_current` ->
	// `Zone._current`) while both assembly dialects keep it as `init_` --
	// measured, stripping it in the assembly path dropped 2.14.0 from 82.4%
	// to 80.8%.
	proseMarkers = []string{"init:"}
	// scrubbedMarkers is what the 2.17-2.18 dialect drops: the member markers
	// AND `init:`. It keeps neither, so it sits between the assembler dialect
	// (keeps both) and prose (drops both plus the mixin chain).
	//
	// Measured: `init:_printClosure@9040228` against `_printClosure`, 151 of
	// the 505 remaining disagreements on dart-2.17.6-gt-arm64 and 141 of 498
	// on 2.18.0.
	scrubbedMarkers = append(append([]string{}, memberMarkers...), proseMarkers...)
)

// NormalizeRecoveredName reduces one of our names to the shape the ELF symbol
// table uses, so the two can be compared for agreement.
func NormalizeRecoveredName(name string) string {
	return normalizeRecovered(name, true)
}

// normalizeRecovered is NormalizeRecoveredName with the private-library
// mangling optionally KEPT. The 2.x assembly dialect preserves it (as
// `_4048458`), so stripping it there turns matching names into disagreements.
func normalizeRecovered(name string, stripMangle bool) string {
	n := reNameSuffix.ReplaceAllString(name, "")
	if stripMangle {
		n = reLibMangle.ReplaceAllString(n, "")
	}
	// Member markers are NOT stripped here. Which of them survive is a
	// property of the ELF dialect, so it is proseFold's decision -- see
	// proseMarkers.
	//
	// An unnamed constructor's Function name is the class followed by a bare
	// `.` -- `_GrowableList@0150898.` -- so stripping the mangling leaves a
	// trailing dot that the ELF does not have.
	n = strings.TrimSuffix(n, ".")
	// Fold spaces to underscores, exactly as NormalizeSymbolName does.
	//
	// This side did not, and the asymmetry made an entire category
	// structurally incapable of agreeing: every `new X` we produce became
	// "new X" here while the ELF's became "new_X" there, so all 1231
	// constructor and allocation-stub symbols on the 3.12.2 arm64 sample
	// counted as disagreements no matter how right the name was. It hid both
	// the 306 constructors that were already correct and the 918 allocation
	// stubs fixed alongside this -- the agreement rate did not move by a
	// single tenth when those were added, which is what exposed it.
	return strings.ReplaceAll(n, " ", "_")
}

// NormalizeSymbolName reduces an ELF symbol to comparable shape.
//
// The names are Dart-side prose rather than identifiers, and two of the
// shapes carry a prefix we do not:
//
//	stub EnsureDeeplyImmutable        we name VM stubs bare
//	assert type is HitTestTarget      we name these TypeTestingStub_<Class>
//
// Both are the same thing said differently, so both are folded here. Getting
// this wrong makes a correct fix look like no improvement: reversing the VM
// stub order fixed all 173 of them and the agreement rate did not move,
// because every one still carried `stub ` on the ELF side.
func NormalizeSymbolName(sym string) string {
	s := strings.TrimSpace(sym)
	s = strings.TrimPrefix(s, "stub ")
	s = foldIsolateStub(s)
	if rest, ok := strings.CutPrefix(s, "assert type is "); ok {
		s = "TypeTestingStub_" + rest
	}
	return reLibMangle.ReplaceAllString(strings.ReplaceAll(s, " ", "_"), "")
}

// NameDisagreement is one function where the two sides disagree after
// normalisation.
type NameDisagreement struct {
	VA   uint64
	Ours string
	ELF  string
}

// NameComparison is the result of checking recovered names against `.symtab`.
type NameComparison struct {
	Compared     int // functions present in both
	Agree        int
	OnlyOurs     int // we named a VA the symbol table does not describe
	OnlySymbols  int // the symbol table describes a VA we produced no name for
	Disagreement []NameDisagreement
}

// AgreementRate is Agree/Compared, or 1 when there was nothing to compare.
func (c NameComparison) AgreementRate() float64 {
	if c.Compared == 0 {
		return 1
	}
	return float64(c.Agree) / float64(c.Compared)
}

// CompareNamesToSymbols checks every name the pipeline recovered against the
// ELF symbol table. symbols is elfx.File.FuncSymbols(); a nil or empty map
// means the build is stripped, which is not an error and yields an empty
// comparison.
//
// Disagreements are returned sorted by address so a failing gate prints the
// same list every run.
// alt holds a SECOND spelling of a recovered name, for the addresses that have
// one: currently the type-testing stubs, whose readable form
// (`TypeTestingStub_List<int>`) and VM form
// (`TypeTestingStub_dart_core__List__dart_core__int`) are the same claim in
// two notations, and which of the two the ELF uses depends on its dialect.
// A VA agrees if EITHER spelling agrees.
//
// This is not a way of getting two chances at a match: both strings are
// generated from the same resolved class and type arguments, so they succeed
// and fail together. What varies is only which notation the symbol table
// happens to be written in.
func CompareNamesToSymbols(recovered, alt map[uint64]string, symbols map[uint64]string) NameComparison {
	var c NameComparison
	if len(symbols) == 0 {
		return c
	}
	for va, ours := range recovered {
		sym, ok := symbols[va]
		if !ok {
			c.OnlyOurs++
			continue
		}
		c.Compared++
		if NamesAgree(ours, sym) {
			c.Agree++
			continue
		}
		if a, ok := alt[va]; ok && a != "" && NamesAgree(a, sym) {
			c.Agree++
			continue
		}
		c.Disagreement = append(c.Disagreement, NameDisagreement{VA: va, Ours: ours, ELF: sym})
	}
	for va := range symbols {
		if _, ok := recovered[va]; !ok {
			c.OnlySymbols++
		}
	}
	sort.Slice(c.Disagreement, func(i, j int) bool {
		return c.Disagreement[i].VA < c.Disagreement[j].VA
	})
	return c
}

// NamesAgree reports whether a recovered name and an ELF symbol describe the
// same function, after folding away the conventions that differ between them.
//
// The ELF side speaks TWO dialects, and which one decides how the comparison
// has to be done:
//
//	3.x   Dart-side prose:  "new StateError", "assert type is String?"
//	2.x   assembly identifiers: "Precompiled_List_List_of_127"
//
// The 2.x form is produced by SnapshotTextObjectNamer::SnapshotNameFor
// (image_snapshot.cc), which builds
//
//	Precompiled_<body>_<code_index>
//
// with body one of Stub_<name>, AllocationStub_<Class>, a type-testing stub
// name, or Function::ToQualifiedCString() -- and then runs
// EnsureAssemblerIdentifier over it, which replaces EVERY non-alphanumeric
// byte with '_'.
//
// That last step is why the two sides cannot be normalised independently. Our
// `new _List@0150898.of` and its `_List_0150898__List_0150898_of` differ in
// separators the ELF has already destroyed, so the only sound comparison is to
// destroy the same information on our side and compare what survives. Doing it
// per-pair rather than per-side is the point: applied unconditionally it would
// blind the 3.x comparison, where the separators are still intact and carry
// real signal.
//
// Measured before this existed: the 2.x ground-truth twins scored 0.0% -- 6830
// compared, 0 agreeing -- purely because every symbol was in the other dialect.
func NamesAgree(ours, sym string) bool {
	if body, allocStub, ok := assemblerBody(sym); ok {
		mine := normalizeRecovered(ours, false)
		if !allocStub {
			// An allocation stub is spelled `new <Class>` on both sides, so it
			// must NOT go through the constructor expansion -- doing so turned
			// `new _ZoneFunction@4048458` into `_ZoneFunction._ZoneFunction`
			// and made every one of them disagree.
			mine = qualifiedCString(mine)
		}
		return asmFold(mine) == asmFold(body)
	}
	if body, allocStub, ok := scrubbedAsmBody(sym); ok {
		// This dialect drops the member markers (`_ByteBuffer.lengthInBytes`
		// for our `_ByteBuffer@7027147.get:lengthInBytes`) while the one
		// above keeps them. See memberMarkers.
		mine := stripMarkers(NormalizeRecoveredName(ours), scrubbedMarkers)
		// This dialect also unwraps the closure marker: `anonymous_closure`,
		// not `<anonymous closure>`. Ours keeps the brackets, and
		// addAssemblerIdentifier maps them through the SDK's OPERATOR table
		// (`<` -> `operator_lt`), which is right for a real `operator <` and
		// wrong here -- it produced
		// `operator_ltanonymous_closureoperator_gt`.
		//
		// Only the brackets around this one marker are removed, not `<` and
		// `>` generally, and only in this dialect: the prose symbols KEEP
		// them (`new Future.<anonymous closure>`) and the assembler dialect
		// turns them into underscores that asmFold collapses away.
		// NormalizeRecoveredName has already folded the space, so the marker
		// arrives as `<anonymous_closure>`, not `<anonymous closure>`.
		mine = strings.ReplaceAll(mine, "<anonymous_closure>", "anonymous_closure")
		if !allocStub {
			mine = qualifiedScrubbed(mine)
		}
		return addAssemblerIdentifier(mine) == addAssemblerIdentifier(body)
	}
	// Prose dialect (3.x). Only here does the ELF reduce a mixin-application
	// owner to its last component and drop the `init:` marker; both assembly
	// dialects above keep the full `&`-chain and the marker (as underscores),
	// so folding our side there breaks matches -- measured, mixin folding
	// dropped 2.14.0 from 82.4% to 75.1% and init: stripping from 82.4% to
	// 80.8%.
	return proseFold(NormalizeRecoveredName(ours)) == NormalizeSymbolName(sym)
}

// proseFold applies the reductions the 3.x prose symbol table makes but the
// assembly dialects do not: a mixin owner to its last component, and the
// `init:` field-initializer marker away.
func proseFold(n string) string {
	n = foldMixinOwner(n)
	// A setter is `set:foo` for us and `foo=` in prose -- the marker does not
	// vanish, it moves to the other end and changes shape. Stripping it
	// without putting the `=` back left every setter disagreeing on the two
	// prose samples: 125 of 420 remaining disagreements on
	// dart-2.19.0-gt-arm64 and 117 of 577 on dart-3.3.0-gt-arm64.
	isSetter := hasMemberPrefix(n, "set:")
	// Prose drops both kinds; the assembler dialect keeps both, and the
	// scrubbed one keeps init: but drops the rest. See memberMarkers.
	n = stripMarkers(n, append(append([]string{}, proseMarkers...), memberMarkers...))
	if isSetter {
		n += "="
	}
	return n
}

// hasMemberPrefix reports whether the member component -- the part after the
// last '.', or the whole name for a top-level function -- starts with marker.
func hasMemberPrefix(n, marker string) bool {
	if i := strings.LastIndex(n, "."); i >= 0 {
		return strings.HasPrefix(n[i+1:], marker)
	}
	return strings.HasPrefix(n, marker)
}

// stripMarkers removes any of the given markers from the member component --
// the part after the last '.', or the whole name for a top-level function.
func stripMarkers(n string, markers []string) string {
	strip := func(s string) string {
		for _, m := range markers {
			s = strings.TrimPrefix(s, m)
		}
		return s
	}
	if i := strings.LastIndex(n, "."); i >= 0 {
		return n[:i+1] + strip(n[i+1:])
	}
	return strip(n)
}

// reAsmIndex is the `_<code_index>` SnapshotNameFor appends to every name.
var reAsmIndex = regexp.MustCompile(`_\d+$`)

// precompiledBody strips the 2.x assembly wrapper and folds its stub shapes
// onto the ones we produce, returning false when the symbol is not in that
// dialect.
func assemblerBody(sym string) (body string, allocStub, ok bool) {
	s, ok := strings.CutPrefix(strings.TrimSpace(sym), "Precompiled_")
	if !ok {
		return "", false, false
	}
	s = reAsmIndex.ReplaceAllString(s, "")
	// Same two foldings NormalizeSymbolName does for the 3.x dialect, in the
	// spelling this one uses: an allocation stub is our `new <Class>`, and a
	// plain stub is bare on our side.
	if rest, ok := strings.CutPrefix(s, "AllocationStub_"); ok {
		return "new_" + rest, true, true
	}
	if rest, ok := strings.CutPrefix(s, "Stub_"); ok {
		return foldIsolateStub(rest), false, true
	}
	return s, false, true
}

// asmIdentifier applies EnsureAssemblerIdentifier's transformation: every byte
// that is not [A-Za-z0-9] becomes '_'.
func asmIdentifier(s string) string {
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		default:
			b[i] = '_'
		}
	}
	return string(b)
}

// qualifiedCString rewrites one of our names into the shape
// Function::ToQualifiedCString() produces, which is what the 2.x assembly
// dialect is built from.
//
// The one systematic difference is constructors. We write `new List.of`; the
// SDK writes the owner and then the qualified member, i.e. `List.List.of`, so
// the class name appears twice. Same for an unnamed constructor: `new Offset`
// against `Offset.Offset`.
func qualifiedCString(n string) string {
	rest, ok := strings.CutPrefix(n, "new_")
	if !ok {
		return n
	}
	owner := rest
	if i := strings.Index(rest, "."); i >= 0 {
		owner = rest[:i]
	}
	return owner + "." + rest
}

// asmFold applies EnsureAssemblerIdentifier and then collapses runs of '_' and
// trims them at the ends.
//
// The collapsing is not cosmetic. ToQualifiedCString renders an absent name
// component as nothing, so a top-level function arrives as `____makeListFixed
// Length` -- four underscores standing in for the empty owner. Ours has no
// such component at all. Since the assembler transformation has already made
// every separator indistinguishable, the run length carries no information
// either side can be held to.
func asmFold(s string) string {
	b := asmIdentifier(s)
	var out []byte
	prevUnderscore := false
	for i := 0; i < len(b); i++ {
		if b[i] == '_' {
			if !prevUnderscore {
				out = append(out, '_')
			}
			prevUnderscore = true
			continue
		}
		prevUnderscore = false
		out = append(out, b[i])
	}
	return collapseSelfDouble(strings.Trim(string(out), "_"))
}

// scrubbedAsmBody recognises the THIRD ELF dialect, introduced at 2.18.0.
//
// SnapshotTextObjectNamer::SnapshotNameFor dropped the "Precompiled_" prefix
// there and switched from EnsureAssemblerIdentifier to AddAssemblerIdentifier,
// which keeps '.' as itself, spells operators out as words, and works from the
// SCRUBBED name -- so the private-library mangling is gone rather than folded
// to underscores (image_snapshot.cc @2.18.0).
//
// Measured before this existed: the 2.18.0 and 2.19.0 twins scored 0.0%, all
// 7587 and 7878 comparisons disagreeing, because every symbol was in a dialect
// neither of the other two branches recognised.
func scrubbedAsmBody(sym string) (body string, allocStub, ok bool) {
	s := strings.TrimSpace(sym)
	if s == "" || strings.ContainsAny(s, " ") {
		return "", false, false // prose dialect
	}
	// A Stub_ symbol is scrubbed-asm even without a code index.
	if rest, cut := strings.CutPrefix(s, "Stub_"); cut {
		return foldIsolateStub(rest), false, true
	}
	// Otherwise the tell of the scrubbed-asm dialect is the trailing
	// `_<code_index>` SnapshotNameFor always appends. Without it the symbol is
	// prose (3.x), which -- crucially -- is the ONLY dialect that reduces a
	// mixin owner to its last component. Treating a spaceless prose name like
	// `_LinkedHashMapMixin._set` as asm routed it through the full-chain
	// comparison and defeated foldMixinOwner, which is exactly the collision
	// this guard removes.
	if !reAsmIndex.MatchString(s) {
		return "", false, false
	}
	s = reAsmIndex.ReplaceAllString(s, "")
	if rest, cut := strings.CutPrefix(s, "AllocationStub_"); cut {
		return "new_" + rest, true, true
	}
	// This dialect ALSO spells an ordinary constructor `new_List.of`, which is
	// our own un-expanded shape rather than ToQualifiedCString's
	// `List.List.of`. Running qualifiedScrubbed over it turns a match into a
	// miss, so the second return value means "already in our `new_` shape,
	// do not expand" -- which is what it always meant, the AllocationStub_
	// prefix simply being the only way it used to be reached.
	//
	// Measured: 187 constructors on dart-2.17.6-gt-arm64 and 191 on 2.18.0
	// disagreed purely because of this, plus the `new _List@0150898.of` cases
	// counted under the private-library bucket.
	if strings.HasPrefix(s, "new_") {
		return s, true, true
	}
	return s, false, true
}

// qualifiedScrubbed is qualifiedCString for the scrubbed dialect: same
// constructor doubling, but the separator that survives is '.', not '_'.
func qualifiedScrubbed(n string) string {
	rest, ok := strings.CutPrefix(n, "new_")
	if !ok {
		return n
	}
	owner := rest
	if i := strings.Index(rest, "."); i >= 0 {
		owner = rest[:i]
	}
	return owner + "." + rest
}

// asmOperatorNames is AddAssemblerIdentifier's operator table, in the SDK's
// own order -- longest first, so `~/` is not read as `~` and `>>>` is not read
// as `>>` (image_snapshot.cc).
var asmOperatorNames = [][2]string{
	{"~/", "operator_truncdiv"},
	{"<<", "operator_sll"},
	{">>>", "operator_srl"},
	{">>", "operator_sra"},
	{"[]=", "operator_set"},
	{"[]", "operator_get"},
	{"unary-", "operator_neg"},
	{"==", "operator_eq"},
	{"<anonymous closure>", "anonymous_closure"},
	{"<=", "operator_le"},
	{">=", "operator_ge"},
	{"+", "operator_add"},
	{"-", "operator_sub"},
	{"*", "operator_mul"},
	{"/", "operator_div"},
	{"%", "operator_mod"},
	{"~", "operator_not"},
	{"&", "operator_and"},
	{"|", "operator_or"},
	{"^", "operator_xor"},
	{"<", "operator_lt"},
	{">", "operator_gt"},
}

// addAssemblerIdentifier mirrors AddAssemblerIdentifier: spell the operators
// out, keep [A-Za-z0-9.], turn everything else into '_', then collapse runs.
func addAssemblerIdentifier(s string) string {
	for _, op := range asmOperatorNames {
		s = strings.ReplaceAll(s, op[0], op[1])
	}
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.':
		default:
			b[i] = '_'
		}
	}
	out := make([]byte, 0, len(b))
	prev := false
	for _, c := range b {
		if c == '_' {
			if !prev {
				out = append(out, c)
			}
			prev = true
			continue
		}
		prev = false
		out = append(out, c)
	}
	return collapseSelfDouble(strings.Trim(string(out), "_"))
}

// foldMixinOwner reduces a mixin-application owner to its last component, for
// COMPARISON ONLY -- it is never written into real output.
//
// Our name for a method on a mixin application is the full synthetic class
// name, `_Map&_HashVMBase&MapMixin&...&_LinkedHashMapMixin._set`, which is the
// actual class name in the snapshot. The ELF symbol drops all but the last
// component: `_LinkedHashMapMixin._set`. Measured on 3.9.2 arm64, the
// last-component rule matches the ELF on 77% of the 744 mixin disagreements.
//
// The other 23% are cases like `MapMixin.update` where the ELF says
// `MapBase.update` -- the method is defined on a SUPERCLASS of the mixin, not
// the mixin, which is not derivable from the class name at all. That is exactly
// why this fold lives here and NOT in the resolver: emitting the last component
// as the real name would assert a defining class that is wrong 23% of the time
// -- the confident-wrong failure this project exists to avoid. The full chain
// is complete and honest; the ELF's short form is a lossy SDK convention, so
// the two are reconciled only for the agreement measurement.
func foldMixinOwner(n string) string {
	dot := strings.LastIndex(n, ".")
	if dot < 0 {
		return n
	}
	owner, member := n[:dot], n[dot:]
	amp := strings.LastIndex(owner, "&")
	if amp < 0 {
		return n
	}
	last := owner[amp+1:]
	// Our synthetic mixin-app names carry a leading '_' the ELF component does
	// not double; leave the component's own leading underscores intact.
	return last + member
}

// collapseSelfDouble folds an immediately-repeated trailing segment `..._M_M`
// down to `..._M`. It runs on BOTH sides of the asm comparison, so it is
// symmetric.
//
// The assembly dialects double a tear-off's name. ToQualifiedCString prepends
// the enclosing function even for an implicit closure, and for a tear-off the
// enclosing function IS the method being torn off -- so `_throwNew` in class
// StateError renders `StateError._throwNew._throwNew` and, after
// EnsureAssemblerIdentifier folds every separator to '_', arrives as
// `StateError_throwNew_throwNew`. A top-level tear-off has no owner and arrives
// as the whole string doubled, `nullDoneHandler_4048458_nullDoneHandler_4048458`.
// Our real output names a tear-off once (the prose convention,
// IsNonImplicitClosure in typeparams.go), so without this the two sides
// disagreed on every tear-off in the Precompiled dialect -- measured, 2.14.0
// dropped 82.4% -> 79.0%. The prose and scrubbed dialects need no equivalent:
// they keep their separators, so the tear-off change already lines both sides up
// there (3.9.2 84.0% -> 91.6%, 2.18.0 79.9% -> 86.3%).
//
// It collapses only an EXACT adjacent repetition of a '_'-delimited suffix, and
// the LONGEST such suffix, so `List_List_of` (a constructor, whose doubling is a
// PREFIX and is reproduced on our side by qualifiedCString) is left untouched.
func collapseSelfDouble(s string) string {
	// Split points are the '_' separators. For each, the tail is everything
	// after it; a collapse is valid when the same-length run immediately before
	// the separator equals the tail. Longest tail wins, so scan from the front.
	for i := 1; i < len(s)-1; i++ {
		if s[i] != '_' {
			continue
		}
		tail := s[i+1:]
		if i-len(tail) < 0 || s[i-1] == '_' {
			continue
		}
		if s[i-len(tail):i] == tail {
			return s[:i]
		}
	}
	return s
}

// foldIsolateStub removes the prefix and suffix the ELF puts on an isolate
// stub, which say only "this is a stub" -- something the name already says.
//
//	prose      _iso_stub_ArrayWriteBarrierStub
//	assembler  Precompiled_Stub__iso_stub_ArrayWriteBarrierStub  (after the
//	           dialect's own Precompiled_/Stub_ stripping)
//	ours       ArrayWriteBarrier
//
// Applied in all three dialects, because all three carry it. Folding it in
// the prose path alone left the 2.x assembler samples with 61 disagreements
// that were pure convention.
//
// The prefix and suffix are removed only together: a bare `SomethingStub`
// keeps its suffix, since the ELF spells the ordinary VM stubs that way too.
func foldIsolateStub(s string) string {
	if rest, ok := strings.CutPrefix(s, "_iso_stub_"); ok {
		return strings.TrimSuffix(rest, "Stub")
	}
	return s
}
