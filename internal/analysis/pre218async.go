package analysis

import (
	"strings"

	"aotopsy/internal/cluster"
	"aotopsy/internal/naming"
)

type pre218ContTarget struct {
	Range cluster.CodeRange
	Kind  string // "async", "async*", or "sync*"
}

// buildPre218Continuations resolves the exact pre-2.18 Dart continuation
// relationship from `ClosureData.parent_function` (SDK object.h:3567-3631
// @2.17.6):
//   - async / async* Function -> unique child `:async_op` closure
//   - sync* Function -> unique child `:sync_op_gen` -> unique grandchild `:sync_op`
//
// Returns:
//   - contByFunc: outer Function.RefID -> continuation CodeRange + kind
//   - contKindByFunc: continuation Function.RefID -> kind (for standalone decompile)
//
// Ambiguous parents (>1 matching continuation child) fail closed.
func buildPre218Continuations(
	result *cluster.Result,
	pl *naming.PoolLookups,
	ranges []cluster.CodeRange,
	paramTypeByCodeIndex map[int]*cluster.NamedObject,
) (contByFunc map[int]pre218ContTarget, contKindByFunc map[int]string) {
	if result == nil || pl == nil || pl.CT == nil || len(result.ClosureData) == 0 || len(ranges) == 0 {
		return nil, nil
	}

	rangeByFuncRef := make(map[int]cluster.CodeRange, len(ranges))
	for _, r := range ranges {
		if r.RefID < 0 || r.Size == 0 {
			continue
		}
		ce := cluster.CodeEntry{RefID: r.RefID, OwnerRef: r.OwnerRef, ClusterIndex: r.Index}
		owner, ok := naming.ResolveCodeOwner(ce, pl.RefToNamed, paramTypeByCodeIndex, pl.CT)
		if !ok || owner == nil || owner.CID != pl.CT.Function || owner.RefID <= 0 {
			continue
		}
		if _, exists := rangeByFuncRef[owner.RefID]; !exists {
			rangeByFuncRef[owner.RefID] = r
		}
	}

	parentByData := make(map[int]int, len(result.ClosureData))
	for i := range result.ClosureData {
		cd := &result.ClosureData[i]
		if cd.ParentFunctionRef > cluster.RefNull {
			parentByData[cd.RefID] = cd.ParentFunctionRef
		}
	}
	if len(parentByData) == 0 {
		return nil, nil
	}

	childrenByParent := make(map[int][]*cluster.NamedObject)
	for i := range result.Named {
		no := &result.Named[i]
		if no.CID != pl.CT.Function || no.IsImplicitClosure() || no.DataRefID <= cluster.RefNull {
			continue
		}
		parentRef, ok := parentByData[no.DataRefID]
		if !ok || parentRef == no.RefID {
			continue
		}
		childrenByParent[parentRef] = append(childrenByParent[parentRef], no)
	}

	funcName := func(no *cluster.NamedObject) string {
		if s, ok := pl.StringForRef(no.NameRefID); ok {
			return s
		}
		return ""
	}
	findUniqueChild := func(parentRef int, suffix string) *cluster.NamedObject {
		var match *cluster.NamedObject
		for _, child := range childrenByParent[parentRef] {
			if isPre218ContinuationName(funcName(child), suffix) {
				if match != nil {
					return nil // ambiguous -> fail closed
				}
				match = child
			}
		}
		return match
	}

	contByFunc = make(map[int]pre218ContTarget)
	contKindByFunc = make(map[int]string)

	for i := range result.Named {
		no := &result.Named[i]
		if no.CID != pl.CT.Function || !no.HasKindTag {
			continue
		}
		switch no.FuncModifier {
		case cluster.FunctionModifierAsync, cluster.FunctionModifierAsyncStar:
			kind := "async"
			if no.FuncModifier == cluster.FunctionModifierAsyncStar {
				kind = "async*"
			}
			child := findUniqueChild(no.RefID, ":async_op")
			if child == nil {
				continue
			}
			contKindByFunc[child.RefID] = kind
			if cr, ok := rangeByFuncRef[child.RefID]; ok {
				contByFunc[no.RefID] = pre218ContTarget{Range: cr, Kind: kind}
			}
		case cluster.FunctionModifierSyncStar:
			gen := findUniqueChild(no.RefID, ":sync_op_gen")
			if gen == nil {
				continue
			}
			// Dart 2.12..2.17.6 names the inner SyncYielding closure `:sync_op`;
			// Dart 2.10.0 returned an unnamed FunctionExpression (`<anonymous closure>`,
			// pkg/kernel/lib/transformations/continuation.dart:448 @2.10.0). User
			// closures inside the sync* body have `op` as parent, not `:sync_op_gen`.
			op := findUniqueChild(gen.RefID, ":sync_op")
			if op == nil {
				op = findUniqueChild(gen.RefID, "<anonymous closure>")
			}
			if op == nil {
				continue
			}
			contKindByFunc[op.RefID] = "sync*"
			if cr, ok := rangeByFuncRef[op.RefID]; ok {
				contByFunc[no.RefID] = pre218ContTarget{Range: cr, Kind: "sync*"}
			}
		}
	}
	if len(contByFunc) == 0 && len(contKindByFunc) == 0 {
		return nil, nil
	}
	return contByFunc, contKindByFunc
}

func isPre218ContinuationName(name, want string) bool {
	if name == want {
		return true
	}
	return strings.HasSuffix(name, "."+want)
}
