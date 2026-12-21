package analysis

import (
	"sort"
	"strings"

	"aotopsy/internal/cluster"
	"aotopsy/internal/naming"
)

// Library cross-referencing: the consumer for the Script/Library capture,
// covering the gap-analysis §6 row "No library → functions xref — Group
// functions by OwnerName; emit library_functions.jsonl".
//
// Note this groups by the owning LIBRARY's url, not by the Script url. They are
// usually the same string for single-file libraries but diverge for a library
// assembled from `part` files: several Scripts, one Library. Grouping by
// Library is what callers asking "what code belongs to package:foo" want.

// LibraryResolver maps a Function (or Class) ref to its owning library URL.
//
// This hoists logic that previously existed only as closures inside
// cmd/aotopsy/decompile_native_cmd.go (effectiveOwnerClassRef /
// libraryURLForClassRef), so the pipeline and the decompiler command resolve
// libraries the same way instead of maintaining two copies.
type LibraryResolver struct {
	pl         *naming.PoolLookups
	classByRef map[int]cluster.ClassInfo
}

// NewLibraryResolver builds the class-ref index needed for library lookups.
func NewLibraryResolver(result *cluster.Result, pl *naming.PoolLookups) *LibraryResolver {
	byRef := make(map[int]cluster.ClassInfo, len(result.Classes))
	for _, ci := range result.Classes {
		byRef[ci.RefID] = ci
	}
	return &LibraryResolver{pl: pl, classByRef: byRef}
}

// EffectiveClassRef resolves a Function's owner to a real Class ref, hopping
// through a PatchClass when Dart wrapped the owner (mixin application, patched
// library). This is the documented PatchClass hop from ARCHITECTURE.md.
func (r *LibraryResolver) EffectiveClassRef(ownerRefID int) int {
	if r.pl == nil || r.pl.CT == nil {
		return ownerRefID
	}
	if owner, ok := r.pl.RefToNamed[ownerRefID]; ok && owner.CID == r.pl.CT.PatchClass {
		return owner.OwnerRefID
	}
	return ownerRefID
}

// LibraryURLForClassRef returns the library URL owning a class, or "".
func (r *LibraryResolver) LibraryURLForClassRef(classRef int) string {
	ci, ok := r.classByRef[classRef]
	if !ok || ci.LibraryRefID < 0 {
		return ""
	}
	return r.pl.ResolveObjectName(ci.LibraryRefID)
}

// flutterSDKPackages are the packages the Flutter SDK itself ships, matched by
// exact package name. A prefix match on "flutter" would also swallow every pub
// package called flutter_*, including an app created with `flutter create`
// (default name flutter_application_1).
var flutterSDKPackages = map[string]bool{
	"flutter":               true,
	"flutter_test":          true,
	"flutter_localizations": true,
	"flutter_driver":        true,
	"flutter_web_plugins":   true,
	"sky_engine":            true,
}

// bundledPackages are pub packages the Flutter SDK depends on and that nearly
// every build links in. They are not framework code, but they are not the
// app's own code either.
var bundledPackages = map[string]bool{
	"vector_math":              true,
	"collection":               true,
	"meta":                     true,
	"typed_data":               true,
	"characters":               true,
	"material_color_utilities": true,
}

// LibraryPackage returns the package name of a "package:<name>/<path>" URL, or
// "" for any other URL.
func LibraryPackage(url string) string {
	rest, ok := strings.CutPrefix(url, "package:")
	if !ok {
		return ""
	}
	name, _, _ := strings.Cut(rest, "/")
	return name
}

// ClassifyLibraryOrigin is the one origin classifier shared by `aotopsy
// classes/functions --origin|--app-only`, `export-dart --app-only` and the
// library_functions.jsonl is_framework flag. It returns "sdk" for dart:*,
// "pkg" for the Flutter SDK packages and the packages bundled with it, "app"
// for everything else, and "unknown" for an empty URL. rootPackage, when
// known (see RootPackage), is always "app".
func ClassifyLibraryOrigin(url, rootPackage string) string {
	if url == "" {
		return "unknown"
	}
	if strings.HasPrefix(url, "dart:") {
		return "sdk"
	}
	pkg := LibraryPackage(url)
	if pkg != "" && pkg == rootPackage {
		return "app"
	}
	if flutterSDKPackages[pkg] || bundledPackages[pkg] {
		return "pkg"
	}
	return "app"
}

// IsFrameworkLibraryURL reports whether a URL belongs to the Dart or Flutter
// SDK rather than to application or third-party code.
func IsFrameworkLibraryURL(url string) bool {
	return strings.HasPrefix(url, "dart:") || flutterSDKPackages[LibraryPackage(url)]
}

// IsMainSymbol reports whether a symbol name is a top-level main, bare or in
// the PC-disambiguated "main_<hex>" form.
func IsMainSymbol(name string) bool {
	return matchesTopLevelSym(name, "main")
}

// RootPackage returns the package that owns the app's top-level main(), given
// the library URLs of every function IsMainSymbol accepts. It is "" when the
// answer is not unique, so the caller falls back to the URL-only rules.
func RootPackage(mainLibraryURLs []string) string {
	root := ""
	for _, url := range mainLibraryURLs {
		pkg := LibraryPackage(url)
		if pkg == "" {
			continue
		}
		if root != "" && root != pkg {
			return ""
		}
		root = pkg
	}
	return root
}

// LibraryFunctionsRecord is one line in library_functions.jsonl.
type LibraryFunctionsRecord struct {
	URL string `json:"url"`
	// IsFramework marks dart:* and Flutter SDK package libraries, so consumers can
	// isolate application code without re-deriving the rule.
	IsFramework bool `json:"is_framework,omitempty"`
	ClassCount  int  `json:"class_count"`
	FuncCount   int  `json:"func_count"`
	// Functions are qualified "Owner.name" where an owner is known, sorted.
	Functions []string `json:"functions,omitempty"`
	// Classes are the class names owned by this library, sorted.
	Classes []string `json:"classes,omitempty"`
}

// BuildLibraryFunctions groups every Function and Class in the snapshot by its
// owning library URL.
//
// It works off the cluster/fill capture rather than the disassembly output, so
// it covers functions that were never disassembled (discarded Code, abstract
// methods) too. Functions whose library cannot be resolved are collected under
// the empty URL and reported as such rather than dropped, so the counts always
// add up to the number of Function objects present.
func BuildLibraryFunctions(result *cluster.Result, pl *naming.PoolLookups) []LibraryFunctionsRecord {
	if pl == nil || pl.CT == nil {
		return nil
	}
	res := NewLibraryResolver(result, pl)

	type bucket struct {
		funcs   []string
		classes []string
	}
	buckets := map[string]*bucket{}
	get := func(url string) *bucket {
		b, ok := buckets[url]
		if !ok {
			b = &bucket{}
			buckets[url] = b
		}
		return b
	}

	for i := range result.Named {
		no := &result.Named[i]
		switch no.CID {
		case pl.CT.Function:
			classRef := res.EffectiveClassRef(no.OwnerRefID)
			url := res.LibraryURLForClassRef(classRef)
			name := pl.FunctionDisplayName(no.RefID)
			get(url).funcs = append(get(url).funcs, name)
		case pl.CT.Class:
			url := res.LibraryURLForClassRef(no.RefID)
			// "::" is the VM's synthetic per-library top-level class (it owns the
			// library's top-level functions, which are already listed under
			// `functions`). It is not a class the source declares, so counting it
			// made class_count one too high for every library.
			if name := pl.ResolveIsolateName(no); name != "" && name != "::" {
				get(url).classes = append(get(url).classes, name)
			}
		}
	}

	records := make([]LibraryFunctionsRecord, 0, len(buckets))
	for url, b := range buckets {
		sort.Strings(b.funcs)
		sort.Strings(b.classes)
		records = append(records, LibraryFunctionsRecord{
			URL:         url,
			IsFramework: IsFrameworkLibraryURL(url),
			ClassCount:  len(b.classes),
			FuncCount:   len(b.funcs),
			Functions:   b.funcs,
			Classes:     b.classes,
		})
	}
	// Deterministic order: unresolved ("") last, then by URL.
	sort.Slice(records, func(i, j int) bool {
		if (records[i].URL == "") != (records[j].URL == "") {
			return records[j].URL == ""
		}
		return records[i].URL < records[j].URL
	})
	return records
}
