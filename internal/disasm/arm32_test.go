package disasm

import (
	"encoding/binary"
	"strings"
	"testing"
)

func encodeARM32Words(words ...uint32) []byte {
	buf := make([]byte, len(words)*4)
	for i, w := range words {
		binary.LittleEndian.PutUint32(buf[i*4:i*4+4], w)
	}
	return buf
}

func TestDisassembleARM32AndScanFunction(t *testing.T) {
	// Function at 0x1000:
	//   0x1000: push {r4, fp, lr}     0xe92d4810
	//   0x1004: ldr r0, [r5, #0xb]    0xe595000b  (PP[1] = "https://example.com")
	//   0x1008: bl 0x1020             0xeb000004  (0x1008 + 8 + 4*4 = 0x1020)
	//   0x100c: cmp r0, #0            0xe3500000
	//   0x1010: beq 0x101c            0x0a000001  (0x1010 + 8 + 1*4 = 0x101c)
	//   0x1014: blx r12               0xe12fff3c
	//   0x1018: add r0, r0, #1        0xe2800001
	//   0x101c: pop {r4, fp, pc}      0xe8bd8810
	code := encodeARM32Words(
		0xe92d4810,
		0xe595000b,
		0xeb000004,
		0xe3500000,
		0x0a000001,
		0xe12fff3c,
		0xe2800001,
		0xe8bd8810,
	)

	syms := map[uint64]string{0x1020: "MyClass.fetch"}
	lookup := func(addr uint64) (string, bool) {
		s, ok := syms[addr]
		return s, ok
	}
	pool := map[int]string{1: `"https://example.com"`}

	res := ScanARM32Function(code, 0x1000, "MyClass.run", lookup, pool, nil)
	if len(res.Insts) != 8 {
		t.Fatalf("decoded %d insts, want 8", len(res.Insts))
	}
	if res.Insts[0].Text != "push {r4, fp, lr}" {
		t.Errorf("inst[0] = %q, want push {r4, fp, lr}", res.Insts[0].Text)
	}
	if !strings.Contains(res.Insts[1].Text, `PP[1] = "https://example.com"`) {
		t.Errorf("inst[1] = %q, missing PP[1] annotation", res.Insts[1].Text)
	}
	if !strings.Contains(res.Insts[2].Text, "bl 0x1020 <MyClass.fetch>") {
		t.Errorf("inst[2] = %q, want bl 0x1020 <MyClass.fetch>", res.Insts[2].Text)
	}
	if res.Insts[7].Text != "pop {r4, fp, pc}" {
		t.Errorf("inst[7] = %q, want pop {r4, fp, pc}", res.Insts[7].Text)
	}

	if len(res.Edges) != 2 {
		t.Fatalf("edges = %d, want 2: %+v", len(res.Edges), res.Edges)
	}
	if res.Edges[0].Kind != "bl" || res.Edges[0].TargetPC != 0x1020 || res.Edges[0].TargetName != "MyClass.fetch" {
		t.Errorf("edge[0] = %+v, want bl -> 0x1020 MyClass.fetch", res.Edges[0])
	}
	// The edge kind is the shared indirect-call class every consumer of
	// call_edges.jsonl understands, not the A32 mnemonic (D-C-01).
	if res.Edges[1].Kind != "blr" || res.Edges[1].Reg != "ip" {
		t.Errorf("edge[1] = %+v, want indirect blr via ip", res.Edges[1])
	}

	if len(res.StringRefs) != 1 || res.StringRefs[0].PoolIdx != 1 || res.StringRefs[0].Value != "https://example.com" {
		t.Errorf("stringRefs = %+v, want single PP[1] https://example.com", res.StringRefs)
	}

	cfg := BuildARM32CFG("MyClass.run", res.Insts)
	if len(cfg.Blocks) != 3 {
		t.Fatalf("CFG blocks = %d, want 3 (entry -> cond branch, fallthrough, return)", len(cfg.Blocks))
	}
	if !cfg.Blocks[2].IsTerm {
		t.Errorf("return block (pop {r4, fp, pc}) not marked terminal")
	}
}

// D-C-03: Assembler::LoadWordFromPoolIndex (assembler_arm.cc:1603-1628
// @3.14.0, same shapes back to LoadWordFromPoolOffset @2.10.0) falls back to
// `LoadImmediate(rd, offset_hi); add rd, pp, rd; ldr rd, [rd, #offset_lo]`
// once offset_hi is not an ARM modified immediate, and LoadImmediate is then
// `movw rd, #lo16; movt rd, #hi16` (LoadDecodableImmediate).
func TestScanARM32PoolLoadsLoadImmediateShape(t *testing.T) {
	// index 300000: element_offset(i) - kHeapObjectTag = 8 + 4*300000 - 1 =
	// 0x124f87, so offset_hi = 0x124000 (not a modified immediate), offset_lo = 0xf87.
	code := encodeARM32Words(
		0xe3040000, // movw r0, #0x4000
		0xe3400012, // movt r0, #0x12
		0xe0850000, // add r0, r5, r0
		0xe5900f87, // ldr r0, [r0, #0xf87]
		0xe12fff1e, // bx lr
	)
	res := ScanARM32Function(code, 0x1000, "A.f", nil, map[int]string{300000: `"secret-endpoint"`}, nil)
	if len(res.StringRefs) != 1 || res.StringRefs[0].PoolIdx != 300000 || res.StringRefs[0].PC != "0x100c" {
		t.Fatalf("StringRefs = %+v, want PP[300000] at 0x100c", res.StringRefs)
	}
}

// D-C-03: a tracked pool base must die when any instruction overwrites its
// register, whatever encoding class writes it.
func TestScanARM32PoolLoadsBaseClobbered(t *testing.T) {
	const (
		addR6Base = 0xe2856a01 // add r6, r5, #0x1000
		ldrViaR6  = 0xe5961007 // ldr r1, [r6, #7] -> PP[1024] if r6 were still the base
	)
	for _, tc := range []struct {
		name    string
		clobber uint32
	}{
		{"ldrh r6, [r0]", 0xe1d060b0},
		{"ldrsh r6, [r0]", 0xe1d060f0},
		{"ldrd r6, r7, [r0]", 0xe1c060d0},
		{"umull r6, r7, r0, r1 (RdLo)", 0xe0876190},
		{"ldr r2, [r6], #4 (post-index writeback)", 0xe4962004},
		{"ldr r2, [r6, #4]! (pre-index writeback)", 0xe5b62004},
		{"ldm r0, {r6}", 0xe8900040},
		{"vmov r6, s0", 0xee106a10},
		{"udiv r6, r0, r1", 0xe736f110},
	} {
		code := encodeARM32Words(addR6Base, tc.clobber, ldrViaR6, 0xe12fff1e)
		res := ScanARM32Function(code, 0x1000, "A.f", nil, map[int]string{1024: `"bogus"`}, nil)
		if len(res.StringRefs) != 0 {
			t.Errorf("%s: StringRefs = %+v, want none (base register overwritten)", tc.name, res.StringRefs)
		}
	}
}

// D-C-04: Dart's ARM backend exits conditionally -- `bx<cc> lr` in asm
// intrinsics (asm_intrinsifier_arm.cc @3.14.0) and `ldrne pc, [THR, #miss]`
// at every AOT monomorphic checked entry (assembler_arm.cc:3521-3535). Each
// must end its block with only the fall-through successor.
func TestBuildARM32CFGConditionalExits(t *testing.T) {
	// 0x1000 cmp r0, #0 ; bxne lr | 0x1008 ldrne pc, [r10, #0x10] | 0x100c mov r0, #1 ; bx lr
	insts := DisassembleARM32(encodeARM32Words(0xe3500000, 0x112fff1e, 0x159af010, 0xe3a00001, 0xe12fff1e), Options{BaseAddr: 0x1000})
	cfg := BuildARM32CFG("A.f", insts)
	if len(cfg.Blocks) != 3 {
		t.Fatalf("blocks = %+v, want 3 (each conditional exit ends a block)", cfg.Blocks)
	}
	for i, b := range cfg.Blocks[:2] {
		if b.IsTerm || len(b.Succs) != 1 || b.Succs[0].BlockID != i+1 || b.Succs[0].Cond != "F" {
			t.Errorf("block %d = %+v, want only a fall-through edge to block %d", i, b, i+1)
		}
	}
	if !cfg.Blocks[2].IsTerm {
		t.Errorf("block 2 (bx lr) not terminal: %+v", cfg.Blocks[2])
	}

	// A data-processing write to PC is a computed jump: `add pc, r1, r2` ends
	// the function's straight-line flow, `addne pc, r1, r2` ends the block.
	for _, tc := range []struct {
		raw      uint32
		wantTerm bool
	}{{0xe081f002, true}, {0x1081f002, false}} {
		insts := DisassembleARM32(encodeARM32Words(tc.raw, 0xe12fff1e), Options{BaseAddr: 0x2000})
		cfg := BuildARM32CFG("A.g", insts)
		if len(cfg.Blocks) != 2 || cfg.Blocks[0].IsTerm != tc.wantTerm {
			t.Errorf("%s: blocks = %+v, want 2 with first IsTerm=%v", insts[0].Text, cfg.Blocks, tc.wantTerm)
		}
	}
}

// D-C-04: IndirectGotoInstr (il_arm.cc:7231-7253 @3.14.0, same tail since
// 2.10.0) computes `mov rT, pc; sub rT, rT, #(CodeSize()+8); add rT, rT, rO;
// bx rT`, i.e. payload start + offsets_[index], where offsets_ is a
// pool-loaded Int32Array.
func TestWireARM32JumpTables(t *testing.T) {
	code := encodeARM32Words(
		0xe595200b, // 0x1000 ldr r2, [r5, #0xb]   PP[1] = offsets_
		0xe0822080, // 0x1004 add r2, r2, r0, lsl #1
		0xe5922007, // 0x1008 ldr r2, [r2, #7]
		0xe1a0100f, // 0x100c mov r1, pc
		0xe2411014, // 0x1010 sub r1, r1, #0x14
		0xe0811002, // 0x1014 add r1, r1, r2
		0xe12fff11, // 0x1018 bx r1
		0xe3a00000, // 0x101c case 0: mov r0, #0
		0xe12fff1e, // 0x1020 bx lr
		0xe3a00001, // 0x1024 case 1: mov r0, #1
		0xe12fff1e, // 0x1028 bx lr
	)
	res := ScanARM32Function(code, 0x1000, "A.f", nil, nil, nil)
	cfg := BuildARM32CFG("A.f", res.Insts)
	tables := map[int][]byte{1: encodeARM32Words(0x24, 0x1c, 0x24)}
	WireARM32JumpTables(&cfg, res.PoolLoads, func(poolIdx int) ([]byte, bool) {
		b, ok := tables[poolIdx]
		return b, ok
	})
	disp := cfg.Blocks[0]
	if disp.IsTerm || len(disp.Succs) != 2 {
		t.Fatalf("dispatch block = %+v, want 2 case successors", disp)
	}
	for i, want := range []uint64{0x1024, 0x101c} {
		got := cfg.Insts[cfg.Blocks[disp.Succs[i].BlockID].Start].Addr
		if got != want {
			t.Errorf("succ %d -> 0x%x, want 0x%x", i, got, want)
		}
	}

	// One offset off a block start invalidates the table: a partial switch
	// would silently renumber the cases after the gap.
	cfg = BuildARM32CFG("A.f", res.Insts)
	WireARM32JumpTables(&cfg, res.PoolLoads, func(int) ([]byte, bool) { return encodeARM32Words(0x1c, 0x20), true })
	if !cfg.Blocks[0].IsTerm || len(cfg.Blocks[0].Succs) != 0 {
		t.Fatalf("dispatch block wired through a table with a mid-block target: %+v", cfg.Blocks[0])
	}
}

// D-C-05: provenance of ARM32 indirect calls. Thread-slot calls are
// `ldr lr, [THR=r10, #off]; blx lr`; dispatch-table calls are
// FlowGraphCompiler::EmitDispatchTableCall (flow_graph_compiler_arm.cc:596-626
// @3.14.0, same shape since 2.10.0): `ldr lr, [r7, cid, lsl #2]` or
// `add lr, r7, cid, lsl #2; [AddImmediate(lr, lr, adj)]; ldr lr, [lr, #off]`,
// then `blx lr`.
func TestScanARM32IndirectCallProvenance(t *testing.T) {
	for _, tc := range []struct {
		name  string
		words []uint32
		via   string
	}{
		{"THR slot", []uint32{0xe59ae1a4, 0xe12fff3e}, "THR+0x1a4"}, // ldr lr, [r10, #0x1a4] ; blx lr
		{"dispatch, offset 0", []uint32{0xe797e100, 0xe12fff3e}, "dispatch_table"},
		{"dispatch, adjusted offset", []uint32{
			0xe087e100, // add lr, r7, r0, lsl #2
			0xe28eea01, // add lr, lr, #0x1000
			0xe59ee018, // ldr lr, [lr, #0x18]
			0xe12fff3e,
		}, "dispatch_table"},
		{"object field load", []uint32{0xe590e004, 0xe12fff3e}, ""}, // ldr lr, [r0, #4]
		{"no definition", []uint32{0xe12fff3c}, ""},                 // blx ip
		{"definition on one path only", []uint32{
			0xe3500000, // cmp r0, #0
			0x0a000000, // beq 0x100c
			0xe59ae008, // ldr lr, [r10, #8]
			0xe12fff3e, // 0x100c: blx lr  (join)
		}, ""},
		{"definition clobbered", []uint32{0xe59ae008, 0xe1a0e000, 0xe12fff3e}, ""}, // ...; mov lr, r0; blx lr
	} {
		code := encodeARM32Words(append(tc.words, 0xe12fff1e)...)
		res := ScanARM32Function(code, 0x1000, "A.f", nil, nil, nil)
		var edges []CallEdge
		for _, e := range res.Edges {
			if e.Kind == "blr" {
				edges = append(edges, e)
			}
		}
		if len(edges) != 1 || edges[0].Via != tc.via {
			t.Errorf("%s: indirect edges = %+v, want one with Via %q", tc.name, edges, tc.via)
		}
	}
}

// D-C-05: with an ARM32 Thread table a Thread-slot call names its field like
// ARM64/x86_64 (`THR.<field>`); an offset the table lacks keeps the raw slot.
func TestScanARM32THRCallNamesField(t *testing.T) {
	thr := map[int]string{0x104: "call_to_runtime_entry_point"} // 3.14.0 PRODUCT ARM
	for _, tc := range []struct {
		ldr uint32
		via string
	}{
		{0xe59ae104, "THR.call_to_runtime_entry_point"}, // ldr lr, [r10, #0x104]
		{0xe59ae1a4, "THR+0x1a4"},                       // ldr lr, [r10, #0x1a4]
	} {
		code := encodeARM32Words(tc.ldr, 0xe12fff3e, 0xe12fff1e) // ...; blx lr; bx lr
		res := ScanARM32Function(code, 0x1000, "A.f", nil, nil, thr)
		if len(res.Edges) != 1 || res.Edges[0].Kind != "blr" || res.Edges[0].Via != tc.via {
			t.Errorf("0x%08x: edges = %+v, want one blr with Via %q", tc.ldr, res.Edges, tc.via)
		}
	}
}

// D-C-05: every immediate-offset access through THR (r10) is a Thread access,
// recorded with its exact width; forms that write r10 back are not.
func TestARM32THRAnnotator(t *testing.T) {
	insts := DisassembleARM32(encodeARM32Words(
		0xe59ac024, // ldr ip, [r10, #0x24]
		0xe58a0030, // str r0, [r10, #0x30]
		0xe5950007, // ldr r0, [r5, #7] (pool, not THR)
		0xe1ca00d0, // ldrd r0, r1, [r10]
	), Options{BaseAddr: 0x1000})
	fields := map[int]string{0x24: "stack_limit", 0x0: "top", 0x4: "end"}

	ann := ARM32THRAnnotator(insts, fields)
	want := []string{"THR.stack_limit", "THR+0x30 write4B[UNRESOLVED]", "", "THR.top; THR.end"}
	for i, w := range want {
		if got := ann(insts[i]); got != w {
			t.Errorf("inst %d (%s): annotation = %q, want %q", i, insts[i].Text, got, w)
		}
	}
	if got := ARM32THRAnnotator(insts, nil)(insts[0]); got != "THR+0x24 read4B[UNRESOLVED]" {
		t.Errorf("without a table: annotation = %q, want an unresolved read", got)
	}
}

func TestExtractARM32THRAccesses(t *testing.T) {
	thr := map[int]string{0x24: "stack_limit", 0x104: "call_to_runtime_entry_point", 0x40: "object_null"}
	insts := DisassembleARM32(encodeARM32Words(
		0xe59ae104, // ldr lr, [r10, #0x104]
		0xe58a0024, // str r0, [r10, #0x24]
		0xe5da1030, // ldrb r1, [r10, #0x30]
		0xe1da00b2, // ldrh r0, [r10, #2]
		0xe1ca04d0, // ldrd r0, r1, [r10, #0x40]
		0xe51a2004, // ldr r2, [r10, #-4]
		0xe49a3004, // ldr r3, [r10], #4   (post-index writes r10)
		0xe5ba3004, // ldr r3, [r10, #4]!  (writeback)
		0xe5950007, // ldr r0, [r5, #7]    (pool, not THR)
		0xe79a0001, // ldr r0, [r10, r1]   (register offset, not static)
	), Options{BaseAddr: 0x1000})
	got := ExtractARM32THRAccesses(insts, thr)

	type want struct {
		pc       uint64
		off      int64
		access   string
		width    int
		reg      int
		resolved bool
	}
	wants := []want{
		{0x1000, 0x104, "read", 4, 14, true},
		{0x1004, 0x24, "write", 4, 0, true},
		{0x1008, 0x30, "read", 1, 1, false},
		{0x100c, 0x2, "read", 2, 0, false},
		{0x1010, 0x40, "read", 4, 0, true},
		{0x1010, 0x44, "read", 4, 1, false},
		{0x1014, -4, "read", 4, 2, false},
	}
	if len(got) != len(wants) {
		t.Fatalf("got %d accesses, want %d: %+v", len(got), len(wants), got)
	}
	for i, w := range wants {
		a := got[i]
		reg := a.DstReg
		if w.access == "write" {
			reg = a.SrcReg
		}
		if a.PC != w.pc || a.THROffset != w.off || string(a.Access) != w.access || a.Width != w.width ||
			reg == nil || *reg != w.reg || a.Resolved != w.resolved {
			t.Errorf("access %d = %+v (reg %v), want %+v", i, a, reg, w)
		}
	}
	if got[0].FieldName != "call_to_runtime_entry_point" {
		t.Errorf("access 0 field = %q, want call_to_runtime_entry_point", got[0].FieldName)
	}
}

func TestARM32Branch(t *testing.T) {
	for _, tc := range []struct {
		name       string
		raw        uint32
		pc         uint64
		target     uint64
		link, isBr bool
	}{
		{"bl forward", 0xeb000004, 0x1008, 0x1020, true, true},
		{"beq forward", 0x0a000001, 0x1010, 0x101c, false, true},
		{"b backward", 0xeafffffe, 0x2000, 0x2000, false, true},
		{"blx imm H=1", 0xfb000000, 0x1000, 0x100a, true, true},
		{"wraps to 32 bits", 0xeb800000, 0x1000, 0xfe001008, true, true}, // 0x1008 - 0x2000000 mod 2^32
		{"blx ip is not immediate", 0xe12fff3c, 0x1000, 0, false, false},
	} {
		target, link, ok := ARM32Branch(tc.raw, tc.pc)
		if ok != tc.isBr || (ok && (target != tc.target || link != tc.link)) {
			t.Errorf("%s: ARM32Branch(0x%08x, 0x%x) = 0x%x, %v, %v; want 0x%x, %v, %v",
				tc.name, tc.raw, tc.pc, target, link, ok, tc.target, tc.link, tc.isBr)
		}
	}
}

func TestDisassembleARM32TruncatedTailAndMOVW(t *testing.T) {
	// movw r0, #0x1234 -> cond=e, 0011 0000 0001 0000 0010 0011 0100 = 0xe3010234
	// bx lr            -> 0xe12fff1e
	// + 2 trailing truncated bytes
	raw := append(encodeARM32Words(0xe3010234, 0xe12fff1e), 0xaa, 0xbb)
	insts := DisassembleARM32(raw, Options{BaseAddr: 0x2000})
	if len(insts) != 3 {
		t.Fatalf("len(insts) = %d, want 3", len(insts))
	}
	if insts[0].Text != "movw r0, #0x1234" {
		t.Errorf("inst[0] = %q, want movw r0, #0x1234", insts[0].Text)
	}
	if insts[1].Text != "bx lr" {
		t.Errorf("inst[1] = %q, want bx lr", insts[1].Text)
	}
	if !insts[2].Bad || insts[2].Mnemonic != ".byte" {
		t.Errorf("inst[2] = %+v, want Bad .byte", insts[2])
	}
}

func TestDisassembleARM32ReviewRegressions(t *testing.T) {
	// 0: ubfx r0, r0, #12, #20  (Dart 2.19+ LoadClassId, width=20 sets bit 20=1): 0xe7f30650
	// 1: smull r0, r1, r2, r3   (64-bit mul, must NOT decode as sbc DP):          0xe0c10392
	// 2: ldrex r1, [r0]         (sync exclusive, must NOT decode as DP):          0xe1901f9f
	// 3: vldr d0, [r0]          (VFP, must NOT be Bad/CFG barrier):               0xed900b00
	// 4: dmb ish                (barrier, must NOT be Bad/CFG barrier):           0xf57ff05b
	// 5: ldr r0, [r5], #7       (post-indexed P=0, must NOT match PP[0]):         0xe4950007
	// 6: add ip, r5, #0x1000    (split pool base +4096):                          0xe285ca01
	// 7: ldr r0, [ip, #0x7]     (split pool load -> offset 4103 -> PP[1024]):     0xe59c0007
	// 8: mov pc, lr             (return):                                         0xe1a0f00e
	code := encodeARM32Words(
		0xe7f30650,
		0xe0c10392,
		0xe1901f9f,
		0xed900b00,
		0xf57ff05b,
		0xe4950007,
		0xe285ca01,
		0xe59c0007,
		0xe1a0f00e,
	)
	pool := map[int]string{
		0:    `"should_not_match_postindex"`,
		1024: `"line1\nline2"`,
	}

	res := ScanARM32Function(code, 0x1000, "Test.fn", nil, pool, nil)
	if res.Insts[0].Text != "ubfx r0, r0, #12, #20" {
		t.Errorf("UBFX width=20 = %q, want %q", res.Insts[0].Text, "ubfx r0, r0, #12, #20")
	}
	if res.Insts[1].Text != "smull r0, r1, r2, r3" {
		t.Errorf("SMULL = %q, want %q", res.Insts[1].Text, "smull r0, r1, r2, r3")
	}
	if res.Insts[2].Text != "ldrex r1, [r0]" {
		t.Errorf("LDREX = %q, want %q", res.Insts[2].Text, "ldrex r1, [r0]")
	}
	if res.Insts[3].Bad || res.Insts[4].Bad {
		t.Errorf("VFP/DMB marked Bad: vfp=%+v dmb=%+v", res.Insts[3], res.Insts[4])
	}
	if res.Insts[4].Mnemonic != "dmb" {
		t.Errorf("DMB = %q, want dmb", res.Insts[4].Text)
	}
	if len(res.StringRefs) != 1 || res.StringRefs[0].PoolIdx != 1024 || res.StringRefs[0].Value != "line1\nline2" {
		t.Fatalf("StringRefs = %+v, want single unquoted PP[1024] (and NO post-index PP[0])", res.StringRefs)
	}

	// Single straight-line CFG block ending in mov pc, lr (VFP/DMB must NOT split it).
	cfg := BuildARM32CFG("Test.fn", res.Insts)
	if len(cfg.Blocks) != 1 || !cfg.Blocks[0].IsTerm {
		t.Fatalf("CFG blocks = %d (IsTerm=%v), want 1 terminal block", len(cfg.Blocks), cfg.Blocks[0].IsTerm)
	}

	// Single-register pop {pc} = ldr pc, [sp], #4 (0xe49df004) must also be FlowRet.
	popPC := DisassembleARM32(encodeARM32Words(0xe49df004), Options{BaseAddr: 0x2000})
	popCFG := BuildARM32CFG("Test.pop", popPC)
	if len(popCFG.Blocks) != 1 || !popCFG.Blocks[0].IsTerm {
		t.Fatalf("ldr pc, [sp], #4 not recognized as return: %+v", popCFG.Blocks)
	}
}
