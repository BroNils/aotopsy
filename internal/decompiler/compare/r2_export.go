package compare

import (
	"encoding/base64"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"aotopsy/internal/artifactfs"
	"aotopsy/internal/strutil"
)

// R2Export exports aotopsy's recovered symbols, classes, and
// annotations in radare2 command format, so analysts can import
// them into an r2 session via `r2 -i aotopsy.r2 libapp.so`.
//
// This is the implementation of Tier 5 item 18 (r2flutter / radare2
// integration). r2flutter (radareorg/r2flutter) is a radare2 plugin
// that brings Dart AOT awareness to r2. aotopsy can export the same
// kind of metadata in r2 command format, so analysts who prefer r2
// can use aotopsy's recovered names without running the r2flutter
// plugin.
//
// r2flutter output format (gh api verified from README.md):
//   - f name @ addr         — flag (symbol) at address
//   - f name.class @ addr   — class flag
//   - CCu base64:... @ addr — safe base64-encoded comment at address
//   - af+ addr name         — function definition
//   - Cf size @ addr        — format (structure) at address
//
// aotopsy exports:
//   - Function names as flags (f)
//   - Class layouts as base64 comments (CCu base64:)
//   - String references as base64 comments (CCu base64:)
//   - Call edges as code xrefs (axt)
type R2Export struct {
	Lines []string
}

// NewR2Export creates an empty r2 export.
func NewR2Export() *R2Export {
	return &R2Export{}
}

// AddFunction adds a function flag.
func (r *R2Export) AddFunction(va uint64, name string) {
	if name == "" {
		return
	}
	// The canonical sanitizer follows r2's actual r_name_check grammar and
	// binds the flag identity to both the raw semantic name and this VA.
	r2Name := strutil.SanitizeR2FlagName(name, va)
	if r2Name == "" {
		return
	}
	r.Lines = append(r.Lines, fmt.Sprintf("f %s @ 0x%x", r2Name, va))
}

// AddComment adds a base64-encoded comment at an address so untrusted snapshot
// strings containing r2 command separators (`;`, `!`, backticks, `|`, `$()`)
// cannot execute commands when imported with `r2 -i`.
func (r *R2Export) AddComment(va uint64, comment string) {
	if comment == "" {
		return
	}
	r.Lines = append(r.Lines, fmt.Sprintf("CCu base64:%s @ 0x%x", base64.StdEncoding.EncodeToString([]byte(comment)), va))
}

// AddClassLayout adds a class layout as a base64-encoded comment.
func (r *R2Export) AddClassLayout(className string, fields []string) {
	if className == "" || len(fields) == 0 {
		return
	}
	comment := fmt.Sprintf("class %s: %s", className, strings.Join(fields, ", "))
	r.Lines = append(r.Lines, fmt.Sprintf("CCu base64:%s", base64.StdEncoding.EncodeToString([]byte(comment))))
}

// AddStringRef adds a base64-encoded string reference comment.
func (r *R2Export) AddStringRef(va uint64, value string) {
	if value == "" {
		return
	}
	r.AddComment(va, "str: "+value)
}

func (r *R2Export) sortedLines() []string {
	cp := append([]string(nil), r.Lines...)
	sort.Strings(cp)
	return cp
}

// Write writes the r2 script to a file.
func (r *R2Export) Write(path string) error {
	content := strings.Join(r.sortedLines(), "\n") + "\n"
	return artifactfs.WriteAtomic(path, 0o644, func(w io.Writer) error {
		_, err := io.WriteString(w, content)
		return err
	})
}

// WriteToDir writes the r2 script to outDir/aotopsy.r2.
func (r *R2Export) WriteToDir(outDir string) error {
	return r.Write(filepath.Join(outDir, "aotopsy.r2"))
}

// String returns the r2 script as a string without mutating r.Lines.
func (r *R2Export) String() string {
	return strings.Join(r.sortedLines(), "\n") + "\n"
}
