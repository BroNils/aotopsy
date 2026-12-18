package compare

import (
	"strings"
	"testing"
)

func TestR2ExportSkipsOnlyAbsentFlagAndKeepsIdentity(t *testing.T) {
	r := NewR2Export()
	r.AddFunction(0x10, "   ")
	if len(r.Lines) != 0 {
		t.Fatalf("lines = %q, want none", r.Lines)
	}

	r.AddFunction(0x20, "[]=")
	r.AddFunction(0x30, "Foo@1")
	if len(r.Lines) != 2 {
		t.Fatalf("lines = %q", r.Lines)
	}
	if !strings.Contains(r.Lines[0], " @ 0x20") || !strings.Contains(r.Lines[1], " @ 0x30") {
		t.Fatalf("r2 identities lost their VA binding: %q", r.Lines)
	}
	if r.Lines[0] == r.Lines[1] {
		t.Fatalf("distinct raw names collapsed: %q", r.Lines)
	}
}

func TestR2ExportNeutralizesCommentInjectionAndStringDoesNotMutate(t *testing.T) {
	r := NewR2Export()
	r.AddComment(0x100, "ok; !id\n!sh")
	r.AddClassLayout("Evil; !sh", []string{"f; !whoami"})
	r.AddStringRef(0x300, "hello; !rm -rf /")

	origLen := len(r.Lines)
	out1 := r.String()
	out2 := r.String()
	if len(r.Lines) != origLen {
		t.Fatalf("String() mutated r.Lines: len=%d, want %d", len(r.Lines), origLen)
	}
	if out1 != out2 {
		t.Fatalf("String() is not idempotent:\n%s\n---\n%s", out1, out2)
	}
	for _, line := range r.Lines {
		if !strings.HasPrefix(line, "CCu base64:") {
			t.Fatalf("comment line not base64-encoded: %q", line)
		}
		if strings.Contains(line, "!") || strings.Contains(line, ";") {
			t.Fatalf("shell/r2 metacharacter leaked into r2 command: %q", line)
		}
	}
}
