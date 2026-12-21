package decompiler

import "testing"

func TestVerifyCFGComparesBranchTargetsNotJustCounts(t *testing.T) {
	fir := newFuncIR("f", 0x1000)
	fir.addBlock(Block{
		ID:      0,
		StartVA: 0x1000,
		Instrs:  []Instr{{Op: OpBranch, CondKind: "eqz", CondReg: "x0"}},
		Succs:   []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
	})
	fir.addBlock(Block{ID: 1, StartVA: 0x1010, Instrs: []Instr{{Op: OpReturn}}})
	fir.addBlock(Block{ID: 2, StartVA: 0x1020, Instrs: []Instr{{Op: OpReturn}}})
	fir.addBlock(Block{ID: 3, StartVA: 0x1030, Instrs: []Instr{{Op: OpReturn}}})

	// Same number of apparent branch edges, but one target is unrelated.
	artifact := Artifact{
		Source:        "if (x0 == 0) { return; } else { return; }",
		VisitedBlocks: map[int]bool{0: true, 1: true, 2: true, 3: true},
		EmittedEdges:  []CFGEdge{{From: 0, To: 1}, {From: 0, To: 3}},
	}
	v := VerifyCFG(fir, artifact)
	if v.MismatchedBranches == 0 || v.MismatchedEdges == 0 {
		t.Fatalf("unrelated target set scored as matching: %+v", v)
	}
	if v.MatchedEdges != 1 || v.TotalEdges != 2 {
		t.Fatalf("edge verification = %d/%d, want 1/2", v.MatchedEdges, v.TotalEdges)
	}
}

func TestVerifyCFGAcceptsEmitterRecordedEdges(t *testing.T) {
	fir := newFuncIR("f", 0x1000)
	fir.ArgRegs = []string{"x0"}
	fir.addBlock(Block{ID: 0, StartVA: 0x1000, Instrs: []Instr{{Op: OpBranch, CondKind: "eqz", CondReg: "x0"}}, Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}}})
	fir.addBlock(Block{ID: 1, StartVA: 0x1010, Instrs: []Instr{{Op: OpReturn}}})
	fir.addBlock(Block{ID: 2, StartVA: 0x1020, Instrs: []Instr{{Op: OpReturn}}})
	art := EmitPseudocode(fir, nil, nil)
	v := VerifyCFG(fir, art)
	if v.MismatchedEdges != 0 || v.MatchedEdges != v.TotalEdges {
		t.Fatalf("emitter's own edges failed verification: %+v edges=%+v", v, art.EmittedEdges)
	}
	if v.ASTUnbalancedConstructs != 0 || len(v.ASTDanglingGotos) != 0 {
		t.Fatalf("emitter output had AST defects: %+v", v)
	}
}

func TestVerifySourceASTCatchesDanglingGotosAndUnbalancedConstructs(t *testing.T) {
	// 1. Dangling goto + unreferenced label.
	src := `void f(dynamic a) {
  if (a == 0) {
    goto block_9;
  }
  block_4:;
  return;
}`
	ast := VerifySourceAST(src)
	if ast.UnbalancedConstructs != 0 {
		t.Errorf("expected balanced constructs, got %d", ast.UnbalancedConstructs)
	}
	if ast.Branches != 1 || ast.Returns != 1 {
		t.Errorf("expected 1 branch, 1 return, got branches=%d returns=%d", ast.Branches, ast.Returns)
	}
	if len(ast.DanglingGotos) != 1 || ast.DanglingGotos[0] != "block_9" {
		t.Errorf("DanglingGotos = %v, want [block_9]", ast.DanglingGotos)
	}
	if len(ast.UnreferencedLabels) != 1 || ast.UnreferencedLabels[0] != "block_4" {
		t.Errorf("UnreferencedLabels = %v, want [block_4]", ast.UnreferencedLabels)
	}

	// 2. Unbalanced opening brace and stray closing brace.
	if got := VerifySourceAST("void f() {\n  if (a) {\n    return;\n}"); got.UnbalancedConstructs == 0 {
		t.Errorf("failed to catch missing closing brace: %+v", got)
	}
	if got := VerifySourceAST("void f() {\n  return;\n}\n}"); got.UnbalancedConstructs == 0 {
		t.Errorf("failed to catch stray closing brace: %+v", got)
	}

	// 3. String literals and comments containing braces, returns, or gotos must NOT trip AST checks.
	clean := `String f(int x) {
  // return 0; goto block_99; {
  try {
    switch (x) {
      case 1:
        while (x > 0) {
          x = x - 1;
        }
        return "{ not unbalanced; return 1; goto block_77; }";
      default:
        throw "err {";
    }
  } catch (e) {
    rethrow;
  }
}`
	c := VerifySourceAST(clean)
	if c.UnbalancedConstructs != 0 {
		t.Errorf("string/comment brace falsely tripped UnbalancedConstructs: %+v", c)
	}
	if len(c.DanglingGotos) != 0 {
		t.Errorf("string/comment goto falsely tripped DanglingGotos: %+v", c)
	}
	if c.Returns != 1 || c.Throws != 2 || c.Loops != 1 || c.TryBlocks != 1 || c.SwitchCases != 2 {
		t.Errorf("unexpected AST counts: %+v", c)
	}

	// 4. Intra-line brace underflow `} {` at depth 0 must fail AND still catch dangling gotos below.
	underflow := "} {\n  goto block_99;\n}"
	u := VerifySourceAST(underflow)
	if u.UnbalancedConstructs == 0 {
		t.Errorf("failed to catch intra-line brace underflow in %q: %+v", underflow, u)
	}
	if len(u.DanglingGotos) != 1 || u.DanglingGotos[0] != "block_99" {
		t.Errorf("early abort hid dangling goto after `}`: %+v", u)
	}

	// 5. Block comments, raw strings, string interpolation with nested quotes,
	// adjacent returns, `return(x);`, and single-line constructs.
	tricky := `int f(int a) {
  /* return 0; goto block_88; { */
  final s1 = r"foo\" + "${bar("a{b; return;")}";
  if (a == 0) { return(1); } else { return;return; }
}`
	tr := VerifySourceAST(tricky)
	if tr.UnbalancedConstructs != 0 {
		t.Errorf("block comment/raw string/interpolation tripped UnbalancedConstructs: %+v", tr)
	}
	if len(tr.DanglingGotos) != 0 {
		t.Errorf("block comment tripped DanglingGotos: %+v", tr)
	}
	if tr.Branches != 1 || tr.Returns != 3 {
		t.Errorf("single-line/adjacent return/branch counts wrong: branches=%d returns=%d (want 1, 3)", tr.Branches, tr.Returns)
	}
}

// TestVerifySourceASTFlagsDeadCodeAndOrphanFreeLabels pins the two claims
// VerifySourceAST makes beyond brace balance: a statement after an
// unconditional return/throw at the same block level is dead code, and a
// label no goto references is a defect unless the emitter declared it as an
// orphan-block entry (`// orphan block N @ 0x...`, emit_walk.go), whose label
// it keeps on purpose (emit.go orphanBlocks).
func TestVerifySourceASTFlagsDeadCodeAndOrphanFreeLabels(t *testing.T) {
	dead := []struct {
		name string
		src  string
		want int
	}{
		{"adjacent_returns", "void f() {\n  return;\n  return;\n}", 1},
		{"adjacent_returns_one_line", "void f() { if (a) { return(1); } else { return;return; } }", 1},
		{"statement_after_throw", "void f() {\n  throw x;\n  y = 1;\n}", 1},
		{"statement_after_rethrow", "void f() {\n  try {\n  } catch (e) {\n    rethrow;\n    y = 1;\n  }\n}", 1},
		{"return_then_close", "void f() {\n  if (a) {\n    return 1;\n  }\n  return 2;\n}", 0},
		{"return_then_label", "void f() {\n  return;\n  block_3:;\n  x = 1;\n}", 0},
		{"return_then_case", "void f() {\n  switch (x) {\n    case 1:\n      return 1;\n    default:\n      return 2;\n  }\n}", 0},
		{"unbraced_if_return", "void f() {\n  if (a) return;\n  y = 1;\n}", 0},
		{"else_return", "void f() {\n  if (a) { x = 1; } else return;\n  y = 1;\n}", 0},
		{"return_closure", "void f() {\n  return () { return 1; };\n}", 0},
		{"return_in_string", "void f() {\n  x = 'return; y';\n  return;\n}", 0},
	}
	for _, c := range dead {
		if got := VerifySourceAST(c.src).UnreachableAfterReturn; got != c.want {
			t.Errorf("%s: UnreachableAfterReturn=%d, want %d\nsource: %q", c.name, got, c.want, c.src)
		}
	}

	orphan := "void f() {\n  return;\n  // --- code omitted by the structured walk, shown verbatim ---\n  // orphan block 4 @ 0x1040\n  block_4:;\n  return;\n}"
	if got := VerifySourceAST(orphan); len(got.UnreferencedLabels) != 0 || got.UnreachableAfterReturn != 0 {
		t.Errorf("declared orphan label flagged: %+v", got)
	}
	fir := newFuncIR("f", 0x1000)
	fir.addBlock(Block{ID: 0, StartVA: 0x1000, Instrs: []Instr{{Op: OpReturn}}})
	for _, src := range []string{"void f() {\n  block_4:;\n  return;\n}", "void f() {\n  return;\n  return;\n}"} {
		if v := VerifyCFG(fir, Artifact{Source: src, VisitedBlocks: map[int]bool{0: true}}); !v.HasASTDefects() {
			t.Errorf("HasASTDefects()=false for %q: %+v", src, v)
		}
	}
	if v := VerifyCFG(fir, Artifact{Source: "void f() {\n  return;\n}", VisitedBlocks: map[int]bool{0: true}}); v.HasASTDefects() {
		t.Errorf("HasASTDefects()=true for clean source: %+v", v)
	}

	// Every decompile path (analysis pipeline, query engine with max_steps)
	// annotates through the same predicate, so a source-only defect with a
	// matching CFG still gets the note.
	if v := VerifyCFG(fir, Artifact{Source: "void f() {\n  return;\n  return;\n}", VisitedBlocks: map[int]bool{0: true}}); !v.NeedsAnnotation() {
		t.Errorf("NeedsAnnotation()=false for dead code after return: %+v", v)
	}
	if v := VerifyCFG(fir, Artifact{Source: "void f() {\n  return;\n}", VisitedBlocks: map[int]bool{0: true}}); v.NeedsAnnotation() {
		t.Errorf("NeedsAnnotation()=true for clean source: %+v", v)
	}
	if !(CFGVerification{MismatchedReturns: 1}).NeedsAnnotation() || !(CFGVerification{MismatchedBranches: 1}).NeedsAnnotation() {
		t.Errorf("NeedsAnnotation() must keep flagging CFG mismatches")
	}

	stray := "void f() {\n  // orphan block 5 @ 0x1050\n  block_4:;\n  return;\n}"
	if got := VerifySourceAST(stray); len(got.UnreferencedLabels) != 1 || got.UnreferencedLabels[0] != "block_4" {
		t.Errorf("orphan marker for another block hid block_4: %+v", got)
	}
}

// TestVerifySourceASTFollowsDartLexicalRules replays the lexer cases of the
// D-D-07 probe. Ground truth is the Dart scanner (SDK @3.12.2
// pkg/_fe_analyzer_shared/lib/src/scanner/abstract_scanner.dart):
// tokenizeMultiLineComment (:1902-1961) counts `/*`/`*/` nesting, and
// tokenizeSingleLineString (:2146-2174) / tokenizeSingleLineRawString
// (:2246-2268) end an unterminated string at the first CR/LF, including one
// right after a backslash.
func TestVerifySourceASTFollowsDartLexicalRules(t *testing.T) {
	cases := []struct {
		name    string
		src     string
		wantBad bool
	}{
		{"nested_interp_ok", "void f() { print(\"${'${x}'}\"); }", false},
		{"nested_interp_brace_in_inner", "void f() { print(\"${'}'}\"); }", false},
		{"interp_map_literal", "void f() { print(\"${ {1: 2}.length }\"); }", false},
		{"raw_triple", "void f() { var s = r'''a } { ''' ; }", false},
		{"triple_with_quote_inside", "void f() { var s = '''it's } here'''; }", false},
		{"triple_spans_lines", "void f() { var s = '''a {\nb'''; }", false},
		{"escaped_quote", "void f() { var s = 'a\\'}'; }", false},
		{"escaped_backslash_then_quote", "void f() { var s = 'a\\\\'; if (x) { } }", false},
		{"comment_in_string", "void f() { var s = '// }'; }", false},
		{"blockcomment_in_string", "void f() { var s = '/* }'; }", false},
		{"string_in_comment", "void f() { // it's }\n  return; }", false},
		{"nested_block_comment_brace", "void f() { /* a /* b */ { */ return; }", false},
		{"nested_block_comment_close_brace", "void f() { /* /* */ } */ return; }", false},
		{"newline_terminates_single_quote", "void f() {\n  x = 'a;\n  if (b) {\n  y = 'c;\n}", true},
		{"newline_terminates_raw_string", "void f() {\n  x = r'a;\n  if (b) {\n  y = r'c;\n}", true},
		{"backslash_newline_terminates_string", "void f() {\n  x = 'a\\\n  if (b) {\n  y = 'c';\n}", true},
		{"unterminated_string_alone", "void f() {\n  x = 'a;\n}", true},
		{"unterminated_block_comment", "void f() { /* a /* b */ }", true},
		{"real_imbalance_after_interp", "void f() { print(\"${a}\"); if (x) { }", true},
		{"unterminated_interp", "void f() { print(\"${a\"); }\nvoid g() {", true},
		{"r_prefix_after_dollar", "void f() { var s = \"$r'\"; }", false},
	}
	for _, c := range cases {
		got := VerifySourceAST(c.src)
		if bad := got.UnbalancedConstructs > 0; bad != c.wantBad {
			t.Errorf("%s: UnbalancedConstructs=%d, want bad=%v\nsource: %q", c.name, got.UnbalancedConstructs, c.wantBad, c.src)
		}
	}
}
