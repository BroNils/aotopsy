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
