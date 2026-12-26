package decompiler

import (
	"fmt"
	"regexp"
	"strings"

	"aotopsy/internal/decompiler/stmt"
)

// Pre-2.18 async / async* / sync* continuation inlining (F-020).
//
// Before Dart 2.18.0's compact SuspendState lowering, `continuation.dart`
// rewrote every `async`, `async*`, and `sync*` function into a thin outer
// wrapper that allocates a Context + `_Future` / `_AsyncStarStreamController` /
// `_SyncIterable` + closure (`:async_op` or `:sync_op_gen` -> `:sync_op`) and
// puts the user's real body inside the closure.
//
// When FuncIR.Pre218ContinuationIR is populated from the exact
// `ClosureData.parent_function` graph (object.h:3567-3631 @2.17.6), we keep
// the outer function's real signature and CFG accounting, extract any
// parameter-to-context-slot captures (`captured_K = argN`), emit the
// continuation body with `stmt.LinearizePre218AsyncStmt`, and splice it into
// the outer function.

var (
	pre218CapturedParamDirectRe = regexp.MustCompile(`\b(captured_\d+)\s*=\s*(arg\d+)(?:\.toSigned\(31\)\s*<<\s*1)?\s*;`)
	pre218CapturedParamSmiAddRe = regexp.MustCompile(`\b(captured_\d+)\s*=\s*(arg\d+)\s*\+\s*(arg\d+)\s*;`)
)

func pre218KindForFunc(fir *FuncIR) string {
	switch {
	case fir.IsAsyncStar:
		return "async*"
	case fir.IsSyncStar:
		return "sync*"
	case fir.IsAsync:
		return "async"
	default:
		return fir.Pre218ContinuationKind
	}
}

func isPre218WrapperBody(bodyLines []string, kind string) bool {
	var code strings.Builder
	for _, line := range bodyLines {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "//") {
			continue
		}
		code.WriteString(t)
		code.WriteByte('\n')
	}
	src := code.String()
	hasClosure := strings.Contains(src, "AllocateClosure") || strings.Contains(src, "new _Closure")
	switch kind {
	case "async":
		return strings.Contains(src, "_asyncThenWrapperHelper") ||
			strings.Contains(src, "_asyncErrorWrapperHelper") ||
			(strings.Contains(src, "new _Future") && hasClosure)
	case "async*":
		return strings.Contains(src, "_AsyncStarStreamController") ||
			((strings.Contains(src, "_asyncThenWrapperHelper") || strings.Contains(src, "_asyncErrorWrapperHelper")) && hasClosure)
	case "sync*":
		return strings.Contains(src, "new _SyncIterable")
	default:
		return false
	}
}

func extractPre218CapturedParams(bodyLines []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range bodyLines {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "//") {
			continue
		}
		var slot, arg string
		if m := pre218CapturedParamSmiAddRe.FindStringSubmatch(t); m != nil {
			// Only Smi-tagging `argN + argN` with identical argument index;
			// distinct `arg0 + arg1` is a real user sum, not a parameter capture.
			if m[2] != m[3] {
				continue
			}
			slot, arg = m[1], m[2]
		} else if m := pre218CapturedParamDirectRe.FindStringSubmatch(t); m != nil {
			slot, arg = m[1], m[2]
		} else {
			continue
		}
		entry := slot + " = " + arg
		if !seen[entry] {
			seen[entry] = true
			out = append(out, entry)
		}
	}
	return out
}

// splitFuncBody extracts (headerLines including opening `{`, innerBodyLines,
// trailingLines after closing `}`). Returns ok=false if braces do not match.
func splitFuncBody(source string) (header, body, trailing []string, ok bool) {
	lines := strings.Split(source, "\n")
	openIdx := -1
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "//") {
			continue
		}
		if strings.HasSuffix(t, "{") {
			openIdx = i
			break
		}
		return nil, nil, nil, false
	}
	if openIdx < 0 {
		return nil, nil, nil, false
	}
	depth := 0
	closeIdx := -1
	for i := openIdx; i < len(lines); i++ {
		depth += stmt.BraceDelta(lines[i])
		if depth == 0 {
			closeIdx = i
			break
		}
		if depth < 0 {
			return nil, nil, nil, false
		}
	}
	if closeIdx <= openIdx {
		return nil, nil, nil, false
	}
	return lines[:openIdx+1], lines[openIdx+1 : closeIdx], lines[closeIdx+1:], true
}

func inlinePre218Continuation(fir *FuncIR, outerArt Artifact, symbols SymbolLookup, pool PoolLookup) Artifact {
	contIR := fir.Pre218ContinuationIR
	if contIR == nil {
		return outerArt
	}
	kind := pre218KindForFunc(fir)
	if kind == "" {
		kind = contIR.Pre218ContinuationKind
	}
	if kind == "" {
		return outerArt
	}
	outerHeader, outerBody, _, okOuter := splitFuncBody(outerArt.Source)
	if !okOuter || !isPre218WrapperBody(outerBody, kind) {
		return outerArt
	}

	// Ensure the continuation IR carries the kind, step budget, and never recurses.
	contCopy := *contIR
	contCopy.Pre218ContinuationIR = nil
	if contCopy.Pre218ContinuationKind == "" {
		contCopy.Pre218ContinuationKind = kind
	}
	if contCopy.MaxSteps == 0 {
		contCopy.MaxSteps = fir.MaxSteps
	}
	contArt := EmitPseudocode(&contCopy, symbols, pool)
	contHeader, contBody, contTrailing, okCont := splitFuncBody(contArt.Source)
	if !okCont {
		return outerArt
	}

	var out []string
	// Drop any stale outer `// local types:` annotation if present in header.
	for _, h := range outerHeader {
		if strings.HasPrefix(strings.TrimSpace(h), "// local types:") {
			continue
		}
		out = append(out, h)
	}
	out = append(out, fmt.Sprintf("  // pre-2.18 %s body inlined from %s (0x%x)", kind, contIR.Name, contIR.EntryVA))
	if captures := extractPre218CapturedParams(outerBody); len(captures) > 0 {
		out = append(out, "  // captured params: "+strings.Join(captures, ", "))
	}
	// Preserve any `// local types:` comment emitted in contHeader (for closures
	// where header annotations preceded `{`).
	for _, h := range contHeader {
		if t := strings.TrimSpace(h); strings.HasPrefix(t, "// local types:") {
			out = append(out, "  "+t)
		}
	}
	out = append(out, contBody...)
	out = append(out, "}")
	out = append(out, contTrailing...)

	outerArt.Source = strings.Join(out, "\n")
	// Emitted body is contArt's body: report contArt's complete Stats and CFG
	// evidence so VerifyCFG and telemetry match the emitted code rather than the
	// discarded wrapper scaffolding.
	outerArt.Stats = contArt.Stats
	outerArt.VisitedBlocks = contArt.VisitedBlocks
	outerArt.EmittedEdges = contArt.EmittedEdges
	if contArt.VerifiedIR != nil {
		outerArt.VerifiedIR = contArt.VerifiedIR
	} else {
		outerArt.VerifiedIR = &contCopy
	}
	outerArt.DuplicatedReturns = contArt.DuplicatedReturns
	outerArt.Pre218Linearized = contArt.Pre218Linearized
	return outerArt
}
