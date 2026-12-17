package sdk

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"aotopsy/internal/sdktest"
	"aotopsy/internal/snapshot"
)

func TestClosureContextLayoutMatchSDK(t *testing.T) {
	sdktest.SkipIfNoSDKTools(t)
	reCont := regexp.MustCompile(`\\\n\s*`)
	reSplit := regexp.MustCompile(`(?m)^#if `)
	reUntaggedClosure := regexp.MustCompile(`(?s)class (?:UntaggedClosure|ClosureLayout) : public (?:UntaggedInstance|InstanceLayout) \{.*?\n\};`)

	parseVal := func(block, key string) (int64, bool) {
		re := regexp.MustCompile(`\b` + regexp.QuoteMeta(key) + `\s*=\s*(0x[0-9a-fA-F]+|\d+)`)
		m := re.FindStringSubmatch(block)
		if m == nil {
			return 0, false
		}
		v, err := strconv.ParseInt(m[1], 0, 64)
		if err != nil {
			return 0, false
		}
		return v, true
	}

	for _, v := range snapshot.SupportedVersions() {
		v := v
		t.Run(v, func(t *testing.T) {
			hdrSrc, err := sdktest.SDKFileAtTag("runtime/vm/compiler/runtime_offsets_extracted.h", v)
			if err != nil {
				t.Fatal(err)
			}
			rawSrc, err := sdktest.SDKFileAtTag("runtime/vm/raw_object.h", v)
			if err != nil {
				t.Fatal(err)
			}
			mc := reUntaggedClosure.FindString(rawSrc)
			if mc == "" {
				t.Fatalf("raw_object.h@%s: missing UntaggedClosure", v)
			}
			wantTearOffRecv := strings.Contains(mc, "COMPRESSED_POINTER_FIELD(ObjectPtr, context)") ||
				snapshot.VersionAtLeast(v, "3.13.0")

			flat := reCont.ReplaceAllString(hdrSrc, " ")
			parts := reSplit.Split(flat, -1)

			// Locate the PRODUCT AOT ARM64 & X64 blocks (uncompressed and compressed).
			// Pre-2.13 headers do not prefix AOT_ or split DART_COMPRESSED_POINTERS.
			for _, archMacro := range []string{"TARGET_ARCH_ARM64", "TARGET_ARCH_X64"} {
				var uncompBlock, compBlock string
				for _, p := range parts[1:] {
					hdr := p
					if nl := strings.IndexByte(p, '\n'); nl >= 0 {
						hdr = p[:nl]
					}
					if !strings.Contains(hdr, archMacro) {
						continue
					}
					if strings.Contains(hdr, "!defined(PRODUCT)") {
						continue
					}
					hasAOT := strings.Contains(p, "AOT_Closure_")
					if !hasAOT && strings.Contains(flat, "AOT_Closure_") {
						continue
					}
					isComp := strings.Contains(hdr, "defined(DART_COMPRESSED_POINTERS)") &&
						!strings.Contains(hdr, "!defined(DART_COMPRESSED_POINTERS)")
					if isComp {
						compBlock = p
					} else {
						uncompBlock = p
					}
				}
				if uncompBlock == "" {
					t.Fatalf("%s@%s: could not locate uncompressed AOT block", archMacro, v)
				}
				checkMode := func(compressed bool, blk string) {
					prefix := ""
					if strings.Contains(blk, "AOT_Closure_") {
						prefix = "AOT_"
					}
					clo, ok := ClosureObjectLayout(v, compressed)
					if !ok {
						t.Fatalf("ClosureObjectLayout(%s, %v) returned !ok", v, compressed)
					}
					if clo.TearOffContextIsReceiver != wantTearOffRecv {
						t.Errorf("TearOffContextIsReceiver(%s) = %v, SDK = %v", v, clo.TearOffContextIsReceiver, wantTearOffRecv)
					}
					checkField := func(name string, got int64) {
						want, found := parseVal(blk, prefix+name)
						if !found {
							if got != -1 && got != 0 {
								t.Errorf("%s compressed=%v %s: got %d, absent in SDK", archMacro, compressed, name, got)
							}
							return
						}
						if got != want {
							t.Errorf("%s compressed=%v %s: got %d, SDK = %d", archMacro, compressed, name, got, want)
						}
					}
					checkField("Closure_instantiator_type_arguments_offset", clo.InstantiatorTAOff)
					checkField("Closure_function_type_arguments_offset", clo.FunctionTAOff)
					checkField("Closure_delayed_type_arguments_offset", clo.DelayedTAOff)
					checkField("Closure_function_offset", clo.FunctionOff)
					checkField("Closure_context_offset", clo.ContextOff)
					checkField("Closure_hash_offset", clo.HashOff)
					checkField("Closure_entry_point_offset", clo.EntryPointOff)
					checkField("Closure_length_and_flags_offset", clo.LengthAndFlagsOff)
					checkField("Closure_elements_start_offset", clo.ElementsStart)
					checkField("Closure_element_size", clo.ElementSize)

					ctx, ok := ContextObjectLayout(v, compressed)
					if !ok {
						t.Fatalf("ContextObjectLayout(%s, %v) returned !ok", v, compressed)
					}
					checkField("Context_num_variables_offset", ctx.NumVarsOff)
					checkField("Context_parent_offset", ctx.ParentOff)
					checkField("Context_header_size", ctx.HeaderSize)
					if wantElem, found := parseVal(blk, prefix+"Context_element_size"); found && ctx.ElementSize != wantElem {
						t.Errorf("%s compressed=%v Context_element_size: got %d, SDK = %d", archMacro, compressed, ctx.ElementSize, wantElem)
					}
				}
				checkMode(false, uncompBlock)
				if compBlock != "" {
					checkMode(true, compBlock)
				}
			}
		})
	}
}
