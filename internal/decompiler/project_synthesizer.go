package decompiler

import (
	"fmt"
	"sort"
	"strings"
)

// FieldDecl represents a field declaration in a Dart class or library.
type FieldDecl struct {
	Name       string
	Type       string
	IsStatic   bool
	IsFinal    bool
	Value      string
	ByteOffset int32 // >0 when known from snapshot layout; rendered as doc comment
}

// MethodDecl represents a method or function declaration.
type MethodDecl struct {
	Name              string
	ReturnType        string
	TypeParams        []string
	Parameters        string
	IsStatic          bool
	IsGetter          bool
	IsSetter          bool
	IsAsync           bool
	IsAsyncStar       bool
	IsSyncStar        bool
	VA                uint64
	PCOffset          uint64
	AlsoNames         []string
	EnclosingFunction string
	Body              string // formatted body inside braces
}

// ClassDecl represents a reconstructed Dart class.
type ClassDecl struct {
	Name       string
	LibraryURL string
	SuperClass string
	Interfaces []string
	Mixins     []string
	IsAbstract bool
	Fields     []FieldDecl
	Methods    []MethodDecl
}

// LibraryDecl represents a reconstructed Dart library or module file.
type LibraryDecl struct {
	URL             string
	Classes         map[string]*ClassDecl
	TopLevelMethods []MethodDecl
	TopLevelFields  []FieldDecl
}

// NewLibraryDecl creates an empty LibraryDecl.
func NewLibraryDecl(url string) *LibraryDecl {
	return &LibraryDecl{
		URL:     url,
		Classes: make(map[string]*ClassDecl),
	}
}

// ExtractSignatureParts parses the signature header emitted by EmitPseudocode
// (`[// comments...\n]<retType> <name>[<T, U>](<params>) [async|async*|sync*] {\n...`)
// into the parameter list, generic type parameter names, and braced body.
func ExtractSignatureParts(source string) (params string, typeParams []string, body string) {
	lines := strings.Split(source, "\n")
	sigIdx := -1
	for i, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "//") {
			continue
		}
		sigIdx = i
		break
	}
	if sigIdx < 0 {
		return "", nil, source
	}
	sigLine := lines[sigIdx]
	brace := strings.LastIndexByte(sigLine, '{')
	if brace < 0 {
		return "", nil, source
	}
	header := strings.TrimSpace(sigLine[:brace])
	// Find the matching parameter list `(...)` from the last `)`.
	if rp := strings.LastIndexByte(header, ')'); rp >= 0 {
		depth := 0
		lp := -1
		for i := rp; i >= 0; i-- {
			switch header[i] {
			case ')':
				depth++
			case '(':
				depth--
				if depth == 0 {
					lp = i
				}
			}
			if lp >= 0 {
				break
			}
		}
		if lp >= 0 {
			params = strings.TrimSpace(header[lp+1 : rp])
			beforeParams := strings.TrimSpace(header[:lp])
			// Check for trailing `<T, U>` on the function name.
			if strings.HasSuffix(beforeParams, ">") {
				angleDepth := 0
				la := -1
				for i := len(beforeParams) - 1; i >= 0; i-- {
					switch beforeParams[i] {
					case '>':
						angleDepth++
					case '<':
						angleDepth--
						if angleDepth == 0 {
							la = i
						}
					}
					if la >= 0 {
						break
					}
				}
				if la >= 0 {
					for _, tp := range strings.Split(beforeParams[la+1:len(beforeParams)-1], ",") {
						if s := strings.TrimSpace(tp); s != "" {
							typeParams = append(typeParams, s)
						}
					}
				}
			}
		}
	}
	bodyLines := append([]string{sigLine[brace:]}, lines[sigIdx+1:]...)
	return params, typeParams, strings.Join(bodyLines, "\n")
}

// SynthesizeClass renders a ClassDecl as complete, deterministic Dart source code.
func SynthesizeClass(c *ClassDecl) string {
	var sb strings.Builder

	if c.IsAbstract {
		sb.WriteString("abstract ")
	}
	sb.WriteString("class ")
	sb.WriteString(c.Name)

	if c.SuperClass != "" && c.SuperClass != "Object" && c.SuperClass != "_Object" {
		sb.WriteString(" extends ")
		sb.WriteString(c.SuperClass)
	}

	if len(c.Mixins) > 0 {
		sb.WriteString(" with ")
		sb.WriteString(strings.Join(c.Mixins, ", "))
	}

	if len(c.Interfaces) > 0 {
		sb.WriteString(" implements ")
		sb.WriteString(strings.Join(c.Interfaces, ", "))
	}

	sb.WriteString(" {\n")

	// Render Fields in deterministic offset/name order.
	if len(c.Fields) > 0 {
		fields := append([]FieldDecl(nil), c.Fields...)
		sort.SliceStable(fields, func(i, j int) bool {
			if fields[i].IsStatic != fields[j].IsStatic {
				return fields[i].IsStatic
			}
			if fields[i].ByteOffset != fields[j].ByteOffset {
				return fields[i].ByteOffset < fields[j].ByteOffset
			}
			return fields[i].Name < fields[j].Name
		})
		for _, f := range fields {
			sb.WriteString("  ")
			if f.IsStatic {
				sb.WriteString("static ")
			}
			if f.IsFinal {
				sb.WriteString("final ")
			}
			t := f.Type
			if t == "" && !f.IsFinal {
				t = "dynamic"
			}
			if t != "" {
				sb.WriteString(t)
				sb.WriteString(" ")
			}
			sb.WriteString(f.Name)
			if f.Value != "" {
				sb.WriteString(" = ")
				sb.WriteString(f.Value)
			}
			sb.WriteString(";")
			if f.ByteOffset > 0 {
				sb.WriteString(fmt.Sprintf(" // +0x%x", f.ByteOffset))
			}
			sb.WriteString("\n")
		}
		sb.WriteString("\n")
	}

	// Render Methods in deterministic (Name, VA) order.
	methods := append([]MethodDecl(nil), c.Methods...)
	sort.SliceStable(methods, func(i, j int) bool {
		if methods[i].Name != methods[j].Name {
			return methods[i].Name < methods[j].Name
		}
		return methods[i].VA < methods[j].VA
	})
	for i, m := range methods {
		if i > 0 {
			sb.WriteString("\n")
		}
		renderMethod(&sb, m, "  ")
	}

	sb.WriteString("}\n")
	return sb.String()
}

// SynthesizeLibrary renders a full Dart library file containing top-level declarations and classes.
func SynthesizeLibrary(lib *LibraryDecl) string {
	var sb strings.Builder

	if lib.URL != "" {
		sb.WriteString(fmt.Sprintf("// Library: %s\n\n", lib.URL))
	}

	// Top-level fields
	if len(lib.TopLevelFields) > 0 {
		fields := append([]FieldDecl(nil), lib.TopLevelFields...)
		sort.SliceStable(fields, func(i, j int) bool { return fields[i].Name < fields[j].Name })
		for _, f := range fields {
			if f.IsFinal {
				sb.WriteString("final ")
			}
			t := f.Type
			if t == "" && !f.IsFinal {
				t = "dynamic"
			}
			if t != "" {
				sb.WriteString(t)
				sb.WriteString(" ")
			}
			sb.WriteString(f.Name)
			if f.Value != "" {
				sb.WriteString(" = ")
				sb.WriteString(f.Value)
			}
			sb.WriteString(";\n")
		}
		sb.WriteString("\n")
	}

	// Top-level methods in deterministic (Name, VA) order.
	if len(lib.TopLevelMethods) > 0 {
		methods := append([]MethodDecl(nil), lib.TopLevelMethods...)
		sort.SliceStable(methods, func(i, j int) bool {
			if methods[i].Name != methods[j].Name {
				return methods[i].Name < methods[j].Name
			}
			return methods[i].VA < methods[j].VA
		})
		for _, m := range methods {
			renderMethod(&sb, m, "")
			sb.WriteString("\n")
		}
	}

	// Sort class names deterministically
	var classNames []string
	for name := range lib.Classes {
		classNames = append(classNames, name)
	}
	sort.Strings(classNames)

	for i, name := range classNames {
		if i > 0 || len(lib.TopLevelMethods) > 0 || len(lib.TopLevelFields) > 0 {
			sb.WriteString("\n")
		}
		c := lib.Classes[name]
		sb.WriteString(SynthesizeClass(c))
	}

	return sb.String()
}

func renderMethod(sb *strings.Builder, m MethodDecl, indent string) {
	if m.VA != 0 {
		if m.PCOffset != 0 {
			sb.WriteString(fmt.Sprintf("%s/// @va 0x%x (pc_offset: 0x%x)\n", indent, m.VA, m.PCOffset))
		} else {
			sb.WriteString(fmt.Sprintf("%s/// @va 0x%x\n", indent, m.VA))
		}
	}
	if m.EnclosingFunction != "" {
		sb.WriteString(fmt.Sprintf("%s/// closure declared in: %s\n", indent, m.EnclosingFunction))
	}
	if len(m.AlsoNames) > 0 {
		const maxAlso = 8
		if len(m.AlsoNames) <= maxAlso {
			sb.WriteString(fmt.Sprintf("%s/// also: %s\n", indent, strings.Join(m.AlsoNames, ", ")))
		} else {
			sb.WriteString(fmt.Sprintf("%s/// also: %s (+%d more)\n", indent, strings.Join(m.AlsoNames[:maxAlso], ", "), len(m.AlsoNames)-maxAlso))
		}
	}

	sb.WriteString(indent)
	if m.IsStatic {
		sb.WriteString("static ")
	}
	retType := m.ReturnType
	if retType == "" || retType == "?" {
		retType = "dynamic"
	}
	tpSuffix := ""
	if len(m.TypeParams) > 0 {
		tpSuffix = "<" + strings.Join(m.TypeParams, ", ") + ">"
	}
	if m.IsGetter {
		sb.WriteString(fmt.Sprintf("%s get %s", retType, m.Name))
	} else if m.IsSetter {
		sb.WriteString(fmt.Sprintf("set %s(%s)", m.Name, m.Parameters))
	} else {
		sb.WriteString(fmt.Sprintf("%s %s%s(%s)", retType, m.Name, tpSuffix, m.Parameters))
	}

	switch {
	case m.IsAsyncStar:
		sb.WriteString(" async*")
	case m.IsSyncStar:
		sb.WriteString(" sync*")
	case m.IsAsync:
		sb.WriteString(" async")
	}

	body := strings.TrimSpace(m.Body)
	if body == "" {
		sb.WriteString(" {}\n")
		return
	}

	// If body starts with `{`, match the main function's closing `}` so any
	// trailing `_block_N` helpers emitted after the main function stay nested as
	// local Dart functions inside this method instead of breaking braces or
	// colliding across methods in class/library scope.
	if mainInner, trailing, ok := splitMainBracedBody(body); ok {
		inner := strings.Trim(mainInner, "\n")
		trailing = strings.TrimSpace(trailing)
		if strings.TrimSpace(inner) == "" && trailing == "" {
			sb.WriteString(" {}\n")
			return
		}
		sb.WriteString(" {\n")
		if strings.TrimSpace(inner) != "" {
			writeReindentedBody(sb, inner, indent+"  ")
		}
		if trailing != "" {
			if strings.TrimSpace(inner) != "" {
				sb.WriteString("\n")
			}
			writeReindentedBody(sb, trailing, indent+"  ")
		}
		sb.WriteString(indent + "}\n")
	} else {
		sb.WriteString(" {\n")
		writeReindentedBody(sb, body, indent+"  ")
		sb.WriteString(indent + "}\n")
	}
}

// splitMainBracedBody locates the closing `}` matching a leading `{` while
// ignoring braces inside Dart string literals and comments. Returns the inner
// text of the first braced block plus any trailing helper functions after it.
func splitMainBracedBody(body string) (mainInner, trailing string, ok bool) {
	if !strings.HasPrefix(body, "{") {
		return "", "", false
	}
	depth := 0
	var quote byte
	inLineComment := false
	inBlockComment := false
	for i := 0; i < len(body); i++ {
		c := body[i]
		if inLineComment {
			if c == '\n' {
				inLineComment = false
			}
			continue
		}
		if inBlockComment {
			if c == '*' && i+1 < len(body) && body[i+1] == '/' {
				inBlockComment = false
				i++
			}
			continue
		}
		if quote != 0 {
			if c == '\\' && i+1 < len(body) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '/' && i+1 < len(body) {
			if body[i+1] == '/' {
				inLineComment = true
				i++
				continue
			}
			if body[i+1] == '*' {
				inBlockComment = true
				i++
				continue
			}
		}
		switch c {
		case '\'', '"':
			quote = c
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return body[1:i], body[i+1:], true
			}
		}
	}
	return "", "", false
}

// writeReindentedBody re-bases a decompiled body under `base` while PRESERVING
// its relative nesting (audit D3). The old code TrimSpace'd every line and
// prepended a fixed indent, which flattened all nested if/for/try bodies to the
// same column. Here we strip only the common leading indentation shared by all
// non-empty lines, then prepend `base`, so inner nesting survives.
func writeReindentedBody(sb *strings.Builder, body, base string) {
	lines := strings.Split(body, "\n")
	common := -1
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		n := len(line) - len(strings.TrimLeft(line, " \t"))
		if common < 0 || n < common {
			common = n
		}
	}
	if common < 0 {
		common = 0
	}
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			sb.WriteString("\n")
			continue
		}
		if len(line) >= common {
			line = line[common:]
		} else {
			line = strings.TrimLeft(line, " \t")
		}
		sb.WriteString(base + strings.TrimRight(line, " \t") + "\n")
	}
}
