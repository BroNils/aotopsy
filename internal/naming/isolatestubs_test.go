package naming

import (
	"encoding/binary"
	"testing"
)

func a64Code(words ...uint32) []byte {
	b := make([]byte, 4*len(words))
	for i, w := range words {
		binary.LittleEndian.PutUint32(b[4*i:], w)
	}
	return b
}

// F-019. The isolate copy of a stub past to_snapshot() is the VM stub's code,
// except the slot of its object-pool loads: InitAsync loads its
// ArgumentsDescriptor from the pool, `ldr x4, [x27, #0x50]` in the VM image and
// `[x27, #0x60]` in the isolate's (dart-3.8.1-gt-arm64, word 2 of 10).
func TestVMStubByCodeArm64(t *testing.T) {
	const (
		stp   = 0xA9BF79FD // stp x29, x30, [x15, #-16]!
		ldrVM = 0xF9402B64 // ldr x4, [x27, #0x50]
		ldrIs = 0xF9403364 // ldr x4, [x27, #0x60]
		ldrX5 = 0xF9403365 // ldr x5, [x27, #0x60]
		ldrX3 = 0xF9403064 // ldr x4, [x3, #0x60]
		ret   = 0xD65F03C0
	)
	vm := []VMStub{
		{Name: "InitAsync", Code: a64Code(stp, ldrVM, 0xD63F03C0, ret)},
		{Name: "Other", Code: a64Code(stp, 0xAA0103E2, 0xD63F03C0, ret)},
	}
	if name, ok := VMStubByCode(a64Code(stp, ldrIs, 0xD63F03C0, ret), vm, true); !ok || name != "InitAsync" {
		t.Fatalf("pool-slot copy: got %q, %v; want InitAsync", name, ok)
	}
	for _, c := range []struct {
		what string
		code []byte
	}{
		{"another destination register", a64Code(stp, ldrX5, 0xD63F03C0, ret)},
		{"a base that is not PP", a64Code(stp, ldrX3, 0xD63F03C0, ret)},
		{"another length", a64Code(stp, ldrIs, ret)},
		{"a non-pool difference", a64Code(stp, ldrVM, 0xD63F0020, ret)},
	} {
		if name, ok := VMStubByCode(c.code, vm, true); ok {
			t.Errorf("%s: named %q", c.what, name)
		}
	}
	// Two VM stubs it copies equally well: no name.
	dup := append(vm, VMStub{Name: "InitSyncStar", Code: a64Code(stp, ldrVM, 0xD63F03C0, ret)})
	if name, ok := VMStubByCode(a64Code(stp, ldrIs, 0xD63F03C0, ret), dup, true); ok {
		t.Errorf("ambiguous code named %q", name)
	}
}

// The same on x86_64: InitAsync's `mov r10, [r15+0x2f]` in the VM image is
// `[r15+0x37]` in the isolate's (dart-2.19.0-gt-x64).
func TestVMStubByCodeX64(t *testing.T) {
	vmCode := []byte{0x55, 0x4D, 0x8B, 0x57, 0x2F, 0xC3}  // push rbp; mov r10, [r15+0x2f]; ret
	isoCode := []byte{0x55, 0x4D, 0x8B, 0x57, 0x37, 0xC3} // [r15+0x37]
	other := []byte{0x55, 0x4D, 0x8B, 0x56, 0x37, 0xC3}   // mov r10, [r14+0x37]: Thread, not PP
	vm := []VMStub{{Name: "InitAsync", Code: vmCode}}
	if name, ok := VMStubByCode(isoCode, vm, false); !ok || name != "InitAsync" {
		t.Fatalf("pool-slot copy: got %q, %v; want InitAsync", name, ok)
	}
	if name, ok := VMStubByCode(other, vm, false); ok {
		t.Errorf("a Thread load named %q", name)
	}
}
