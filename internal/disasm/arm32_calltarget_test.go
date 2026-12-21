package disasm

import "testing"

func TestARM32DirectBranchTargets(t *testing.T) {
	const pc = 0x1000
	cases := []struct {
		name     string
		raw      uint32
		wantCall uint64
		isCall   bool
		wantB    uint64
		isB      bool
	}{
		{"bl +8", 0xeb000002, pc + 8 + 8, true, 0, false},
		{"bl backwards", 0xebfffffe, pc, true, 0, false},
		{"conditional bleq", 0x0b000000, pc + 8, true, 0, false},
		{"blx imm h=0", 0xfa000001, pc + 8 + 4, true, 0, false},
		{"blx imm h=1", 0xfb000001, pc + 8 + 4 + 2, true, 0, false},
		{"b +8", 0xea000002, 0, false, pc + 8 + 8, true},
		{"bne", 0x1a000000, 0, false, pc + 8, true},
		{"mov r0, r0", 0xe1a00000, 0, false, 0, false},
		{"bx lr", 0xe12fff1e, 0, false, 0, false},
	}
	for _, tc := range cases {
		target, link, ok := ARM32Branch(tc.raw, pc)
		isCall, isB := ok && link, ok && !link
		if isCall != tc.isCall || (isCall && target != tc.wantCall) {
			t.Errorf("%s: call = (%#x, %v), want (%#x, %v)", tc.name, target, isCall, tc.wantCall, tc.isCall)
		}
		if isB != tc.isB || (isB && target != tc.wantB) {
			t.Errorf("%s: branch = (%#x, %v), want (%#x, %v)", tc.name, target, isB, tc.wantB, tc.isB)
		}
	}
}
