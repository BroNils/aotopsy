// Package text reads the pseudocode aotopsy prints for a function into an AST
// the oracle can evaluate (tools/semoracle/RULES.md). It is its own reading of the
// text: it shares no code with internal/decompiler, which is what the oracle
// judges.
//
// What the text does not say is a Marker (see Markers). Comments are dropped,
// except those that say something the code does not: see Stmt.Comment,
// Func.InlinedFrom and the statement forms in Markers.
package text

// Func is one printed function.
type Func struct {
	Name   string
	Params []Param
	Async  string // "", "async", "async*" or "sync*"
	Body   []Stmt
	// Helpers are the `_block_N` functions printed after this one, which its
	// `return _block_N(...)` statements call.
	Helpers []*Func
	// InlinedFrom is the address of the pre-2.18 continuation whose body is
	// printed here, from its comment; 0 when the body is the function's own.
	InlinedFrom uint64
}

// Param is one parameter of the printed signature. Type is empty for the
// parameters of a `_block_N` helper, which are printed without one.
type Param struct {
	Name, Type string
}

// Stmt is a statement: *Decl, *Assign, *ExprStmt, *If, *While, *DoWhile, *For,
// *ForIn, *Switch, *Try, *Return, *Break, *Continue, *Label, *Goto, *Throw,
// *Yield or *Marker.
type Stmt interface{ Base() *StmtBase }

// StmtBase is what every statement has.
type StmtBase struct {
	// Line is the line the statement begins on, from 1, in the source given to
	// Parse; for a labelled loop that of the label. An Assign or a Marker inside an
	// expression has none.
	Line int
	// Comment is the statement's trailing comment, without the `//`, when it
	// says what the call in it is: "runtime entry ..." (a runtime entry, not a
	// Dart function) or "... indirect via: R" (the printed callee name is a
	// guess).
	Comment string
}

// Base gives access to what every statement has.
func (b *StmtBase) Base() *StmtBase { return b }

// Expr is an expression: *Int, *Double, *Str, *Bool, *Null, *Ident, *Field,
// *Index, *Call, *New, *Unary, *Binary, *Cond, *Is, *As, *List, *Record,
// *Cascade, *Await, *Deref, *Assign or *Marker.
type Expr interface{ expr() }

// Int is an integer literal. A hexadecimal or decimal literal above MaxInt64
// holds the same 64 bits, as in Dart.
type Int struct{ Value int64 }

// Double is a floating-point literal, including double.nan, double.infinity and
// double.negativeInfinity.
type Double struct{ Value float64 }

// Str is a string literal, in its literal and interpolated parts.
type Str struct{ Parts []Part }

// Part is a piece of a Str: the characters Text, or, when X is set, the
// interpolated expression X.
type Part struct {
	Text string
	X    Expr
}

// Bool is true or false.
type Bool struct{ Value bool }

// Null is null.
type Null struct{}

// Ident is a name the text does not decompose: a local, a parameter, a class or
// a function. It keeps the printed spelling, with `@123` library keys, `&…`
// mixin marks and `<...>` type arguments.
type Ident struct{ Name string }

// Field is `X.Name`, or `X?.Name`. Name may be an operator (`+`, `[]=`),
// `<anonymous closure>`, a prefixed name (`get:x`) or empty (the unnamed
// constructor in `StringBuffer.(...)`). In a cascade section the innermost X is
// nil: it stands for the cascade's target.
type Field struct {
	X         Expr
	Name      string
	NullAware bool
}

// Index is `X[Index]`. In a cascade section a nil X is the cascade's target.
type Index struct{ X, Index Expr }

// Call is `Fn(Args)`, with the type arguments of `Fn<T>(Args)` in TypeArgs.
type Call struct {
	Fn       Expr
	TypeArgs string
	Args     []Arg
}

// Arg is an argument or a record field; Name is empty for a positional one.
type Arg struct {
	Name  string
	Value Expr
}

// New is `new Class(Args)`. Class is the printed name up to the argument list,
// which may end in `.` (unnamed constructor).
type New struct {
	Class string
	Args  []Arg
}

// Unary is `-X`, `!X` or `~X`.
type Unary struct {
	Op string
	X  Expr
}

// Binary is `L Op R`, grouped by Dart's precedence.
type Binary struct {
	Op   string
	L, R Expr
}

// Cond is `If ? Then : Else`.
type Cond struct{ If, Then, Else Expr }

// Is is `X is Type`, or `X is! Type` when Not is set.
type Is struct {
	X    Expr
	Type string
	Not  bool
}

// As is `X as Type`.
type As struct {
	X    Expr
	Type string
}

// List is a collection literal: `[...]`, `const [...]`, or the set `{...}`.
type List struct {
	Elems    []Expr
	TypeArgs string // as in `<dynamic>{}`
	Const    bool
	Set      bool
}

// Record is a record literal `(a, b)`, `(a,)` or `(x: a, y: b)`.
type Record struct{ Fields []Arg }

// Cascade is `X..s1..s2`. Each section is an expression whose innermost
// receiver is nil, standing for X.
type Cascade struct {
	X        Expr
	Sections []Expr
}

// Await is `await X`.
type Await struct{ X Expr }

// Deref is `*(X)`: the memory at the address X.
type Deref struct{ X Expr }

// Assign is `Target Op Value`, Op being `=`, `??=` or a compound assignment.
type Assign struct {
	StmtBase
	Target Expr
	Op     string
	Value  Expr
}

// Marker stands where the text does not say the value, or the control flow. Form
// is one of the rows of Markers; Text is what is printed there.
type Marker struct {
	StmtBase
	Form string
	Text string
}

// Decl is `var`, `final` or `const`, with an optional Type; Value is nil for a
// declaration without initialiser.
type Decl struct {
	StmtBase
	Kind, Type, Name string
	Value            Expr
}

// ExprStmt is an expression used as a statement.
type ExprStmt struct {
	StmtBase
	X Expr
}

// If is `if (Cond) {Then} else {Else}`; an `else if` chain is an Else holding
// one If.
type If struct {
	StmtBase
	Cond       Expr
	Then, Else []Stmt
}

// While is `while (Cond) {Body}`, with its label if it has one.
type While struct {
	StmtBase
	Label string
	Cond  Expr
	Body  []Stmt
}

// DoWhile is `do {Body} while (Cond);`.
type DoWhile struct {
	StmtBase
	Label string
	Body  []Stmt
	Cond  Expr
}

// For is `for (Init; Cond; Step) {Body}`; each of the three may be nil.
type For struct {
	StmtBase
	Label string
	Init  Stmt
	Cond  Expr
	Step  Stmt
	Body  []Stmt
}

// ForIn is `for (Var in Iterable) {Body}`, or `await for` when Await is set.
type ForIn struct {
	StmtBase
	Label    string
	Await    bool
	Var      string
	Iterable Expr
	Body     []Stmt
}

// Switch is a `switch` statement. As in Dart 3, a case does not fall through.
type Switch struct {
	StmtBase
	X     Expr
	Cases []Case
}

// Case is one body of a Switch with all the labels that lead to it.
type Case struct {
	Values  []Expr
	Default bool
	Body    []Stmt
}

// Try is `try {Body}` and its clauses.
type Try struct {
	StmtBase
	Body    []Stmt
	Catches []Catch
}

// Catch is `on On catch (Exc, Stack) {Body}`; On and Stack may be empty.
type Catch struct {
	On, Exc, Stack string
	Body           []Stmt
}

// Return is `return;` (nil Value) or `return Value;`.
type Return struct {
	StmtBase
	Value Expr
}

// Break is `break;` or `break Label;`.
type Break struct {
	StmtBase
	Label string
}

// Continue is `continue;` or `continue Label;`.
type Continue struct {
	StmtBase
	Label string
}

// Label is `Name:;`, the target of a Goto. The label of a loop is in the loop.
type Label struct {
	StmtBase
	Name string
}

// Goto is `goto Label;`.
type Goto struct {
	StmtBase
	Label string
}

// Throw is `throw Value;`.
type Throw struct {
	StmtBase
	Value Expr
}

// Yield is `yield Value;`, or `yield* Value;` when Star is set.
type Yield struct {
	StmtBase
	Star  bool
	Value Expr
}

func (*Int) expr()     {}
func (*Double) expr()  {}
func (*Str) expr()     {}
func (*Bool) expr()    {}
func (*Null) expr()    {}
func (*Ident) expr()   {}
func (*Field) expr()   {}
func (*Index) expr()   {}
func (*Call) expr()    {}
func (*New) expr()     {}
func (*Unary) expr()   {}
func (*Binary) expr()  {}
func (*Cond) expr()    {}
func (*Is) expr()      {}
func (*As) expr()      {}
func (*List) expr()    {}
func (*Record) expr()  {}
func (*Cascade) expr() {}
func (*Await) expr()   {}
func (*Deref) expr()   {}
func (*Assign) expr()  {}
func (*Marker) expr()  {}

// The forms of a Marker.
const (
	RawRegister      = "raw-register"
	StackPointer     = "stack-pointer"
	DispatchTarget   = "dispatch-target"
	IndirectTarget   = "indirect-target"
	PoolPlaceholder  = "pool-placeholder"
	TypeConstant     = "type-constant"
	TypeArguments    = "type-arguments"
	ConstInstance    = "const-instance"
	ClosureConstant  = "closure-constant"
	PCRelative       = "pc-relative"
	UnknownCondition = "unknown-condition"
	FlagCondition    = "flag-condition"
	UnknownArguments = "unknown-arguments"

	OrphanSection      = "orphan-section"
	GotoNotEmitted     = "goto-not-emitted"
	IndirectJump       = "indirect-jump"
	UnresolvedJump     = "unresolved-jump"
	UnresolvedBranch   = "unresolved-branch"
	HelperBudget       = "helper-budget"
	StepBudget         = "step-budget"
	NonLastBranch      = "non-last-branch"
	NonLastJump        = "non-last-jump"
	CaseTargetMissing  = "case-target-missing"
	HandlerMissing     = "handler-missing"
	UnreachableDefault = "unreachable-default"
)

// MarkerForm documents one form of Marker.
type MarkerForm struct {
	Form    string
	Example string // as printed
	Meaning string // what is not known
}

// Markers is the fixed list of the forms the text uses for something it does not
// say (tools/semoracle/RULES.md R15). The first group stands for a value, the second
// for control flow that is not printed. A name that is neither a parameter nor
// assigned is unknown too, but is an Ident: only the evaluator can tell. So are
// the forms that have their own node: `*(e)` is a Deref, and `dispatchCall`,
// `dynamicCall` and `native_transition_call` are Calls.
var Markers = []MarkerForm{
	{RawRegister, "x21", "a machine register nothing in the text assigns"},
	{StackPointer, "SP", "the Dart stack pointer"},
	{DispatchTarget, "dispatchTarget", "the target register of an indirect call (also cachedTarget)"},
	{IndirectTarget, "indirectTarget_x2", "the target register of an indirect call"},
	{PoolPlaceholder, "<SubtypeTestCache>", "a pool object the printer only names by kind"},
	{TypeConstant, "Type: List<int>", "a Type object from the pool"},
	{TypeArguments, "TypeArgs: <int>", "a TypeArguments object from the pool"},
	{ConstInstance, "constInstance(JsonCodec)", "a constant object from the pool (also `const Foo()`)"},
	{ClosureConstant, "closure(main)", "a constant closure from the pool"},
	{PCRelative, ".+0x4", "an address relative to the instruction"},
	{UnknownCondition, "/* cond */", "a branch condition that was not recovered"},
	{FlagCondition, "/* eq */", "a condition on flags whose comparison was not recovered"},
	{UnknownArguments, "f(/* arguments */)", "the arguments of a call, or the elements of a list, printed as a comment only"},

	{OrphanSection, "// --- code omitted by the structured walk, shown verbatim ---",
		"what runs next: the blocks printed after it are reached only by a goto"},
	{GotoNotEmitted, "/* goto block_3: block not emitted */", "a jump to a block that is not printed"},
	{IndirectJump, "// indirect jump via x3 (target computed at runtime)", "where an indirect jump goes"},
	{UnresolvedJump, "// unresolved jump target", "where a jump goes"},
	{UnresolvedBranch, "// unresolved branch target", "where a branch goes"},
	{HelperBudget, "// unresolved block_7: helper budget exhausted", "a block that is not printed"},
	{StepBudget, "// analysis budget exceeded, remaining control flow omitted", "the rest of the control flow"},
	{NonLastBranch, "// non-last branch (cond=cmp vs)", "a branch inside a block"},
	{NonLastJump, "// non-last jump to 0x1234", "a jump inside a block"},
	{CaseTargetMissing, "// case target block -1 not recovered", "the body of a case"},
	{HandlerMissing, "// handler at 0x1234 (block not recovered)", "the body of a catch clause"},
	{UnreachableDefault, "// unreachable", "what a default clause the printer believes unreachable does"},
}
