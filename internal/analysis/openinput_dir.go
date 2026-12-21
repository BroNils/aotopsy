package analysis

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	maxDirWalkDepth   = 6
	maxDirWalkEntries = 4096
)

type dirCand struct {
	absPath     string
	relPath     string // slash-separated, relative to the input directory
	abi         string
	isPreferred bool
}

// dirBinaryLayouts are the places an unpacked APK, AAB, IPA or macOS app keeps
// the Dart AOT binary, relative to the input directory. A "*" segment matches
// any directory entry that is not a symlink, "*.app" an app bundle.
var dirBinaryLayouts = []struct{ pattern, abi string }{
	{"lib/arm64-v8a/libapp.so", "arm64-v8a"},
	{"lib/armeabi-v7a/libapp.so", "armeabi-v7a"},
	{"lib/x86_64/libapp.so", "x86_64"},
	{"base/lib/arm64-v8a/libapp.so", "arm64-v8a"},
	{"base/lib/armeabi-v7a/libapp.so", "armeabi-v7a"},
	{"base/lib/x86_64/libapp.so", "x86_64"},
	{"Payload/*.app/Frameworks/App.framework/App", "ios"},
	{"Frameworks/App.framework/App", "ios"},
	{"App.framework/App", "ios"},
	// macOS frameworks are versioned bundles: App.framework/App is a symlink
	// into Versions/Current, which the scan never follows.
	{"Contents/Frameworks/App.framework/Versions/*/App", "macos"},
	{"Frameworks/App.framework/Versions/*/App", "macos"},
	{"App.framework/Versions/*/App", "macos"},
}

// dirAssetLayouts are the matching flutter_assets directories. Metadata is read
// only from these (like zip mode, which requires the flutter_assets path), so a
// NOTICES or kernel_blob.bin elsewhere in the tree is never taken for Flutter's.
var dirAssetLayouts = []string{
	"assets/flutter_assets",
	"base/assets/flutter_assets",
	"Payload/*.app/Frameworks/App.framework/flutter_assets",
	"Frameworks/App.framework/flutter_assets",
	"App.framework/flutter_assets",
	"Contents/Frameworks/App.framework/Versions/*/Resources/flutter_assets",
	"Frameworks/App.framework/Versions/*/Resources/flutter_assets",
	"App.framework/Versions/*/Resources/flutter_assets",
}

// knownDirCandidates probes dirBinaryLayouts without walking the tree, so the
// cost does not depend on how many assets the app ships.
func knownDirCandidates(root string) []dirCand {
	var out []dirCand
	for _, l := range dirBinaryLayouts {
		for _, rel := range expandDirLayout(root, l.pattern, false) {
			out = append(out, dirCand{absPath: filepath.Join(root, filepath.FromSlash(rel)), relPath: rel, abi: l.abi, isPreferred: true})
		}
	}
	return out
}

// expandDirLayout resolves pattern under root without ever following a symlink
// (the tree is untrusted) and returns the matches as slash-separated relative
// paths: regular files, or directories when wantDir is set. Directory entries
// matched by a "*" segment named after "Versions" list the target of the
// "Current" symlink first.
func expandDirLayout(root, pattern string, wantDir bool) []string {
	segs := strings.Split(pattern, "/")
	var out []string
	var rec func(cur, rel string, i int)
	rec = func(cur, rel string, i int) {
		if i == len(segs) {
			out = append(out, rel)
			return
		}
		seg := segs[i]
		last := i == len(segs)-1
		wantRegular := last && !wantDir
		join := func(name string) string {
			if rel == "" {
				return name
			}
			return rel + "/" + name
		}
		if !strings.Contains(seg, "*") {
			info, err := os.Lstat(filepath.Join(cur, seg))
			if err != nil || (wantRegular && !info.Mode().IsRegular()) || (!wantRegular && !info.IsDir()) {
				return
			}
			rec(filepath.Join(cur, seg), join(seg), i+1)
			return
		}
		entries, err := os.ReadDir(cur)
		if err != nil {
			return
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if e.Type()&os.ModeSymlink != 0 {
				continue
			}
			if (wantRegular && !e.Type().IsRegular()) || (!wantRegular && !e.IsDir()) {
				continue
			}
			if ok, _ := path.Match(seg, e.Name()); ok {
				names = append(names, e.Name())
			}
		}
		if i > 0 && segs[i-1] == "Versions" {
			names = currentVersionFirst(cur, names)
		}
		for _, name := range names {
			rec(filepath.Join(cur, name), join(name), i+1)
		}
	}
	rec(root, "", 0)
	return out
}

// currentVersionFirst moves the version that the Versions/Current symlink names
// to the front. Only a plain single-element target is honoured; the link is
// read, never followed.
func currentVersionFirst(versionsDir string, names []string) []string {
	target, err := os.Readlink(filepath.Join(versionsDir, "Current"))
	if err != nil || target == "" || strings.ContainsAny(target, `/\`) || target == "." || target == ".." {
		return names
	}
	for i, n := range names {
		if n == target {
			return append([]string{n}, append(names[:i:i], names[i+1:]...)...)
		}
	}
	return names
}

// walkDirCandidates is the fallback for trees that do not follow a known
// layout (for example a Flutter build tree). The walk is bounded; when it stops
// early the reason is returned in notes so callers can name the limit instead
// of reporting "no binary" without a cause. A stop never discards candidates
// already found.
func walkDirCandidates(root string) (cands []dirCand, notes []string) {
	visited := 0
	depthNoted := false
	budgetHit := false

	var walk func(cur, relPrefix string, depth int)
	walk = func(cur, relPrefix string, depth int) {
		if depth > maxDirWalkDepth {
			if !depthNoted {
				depthNoted = true
				notes = append(notes, fmt.Sprintf("depth limit %d reached below %q; point the input at the directory that contains lib/<abi>/libapp.so or App.framework", maxDirWalkDepth, relPrefix))
			}
			return
		}
		entries, err := os.ReadDir(cur)
		if err != nil {
			notes = append(notes, fmt.Sprintf("skipped unreadable directory %q: %v", relPrefix, err))
			return
		}
		for _, e := range entries {
			if budgetHit {
				return
			}
			visited++
			if visited > maxDirWalkEntries {
				budgetHit = true
				notes = append(notes, fmt.Sprintf("entry limit %d reached; point the input at the directory that contains lib/<abi>/libapp.so or App.framework", maxDirWalkEntries))
				return
			}
			// Do not follow symlinks while walking untrusted extracted directories.
			if e.Type()&os.ModeSymlink != 0 {
				continue
			}
			name := e.Name()
			rel := name
			if relPrefix != "" {
				rel = relPrefix + "/" + name
			}
			full := filepath.Join(cur, name)
			if e.IsDir() {
				walk(full, rel, depth+1)
				continue
			}
			if !e.Type().IsRegular() {
				continue
			}
			switch {
			case name == "libapp.so":
				abi := ""
				if a, ok := nativeLibraryABI(rel); ok {
					abi = a
				} else if parent := filepath.Base(cur); parent == "arm64-v8a" || parent == "armeabi-v7a" || parent == "x86_64" {
					abi = parent
				}
				cands = append(cands, dirCand{absPath: full, relPath: rel, abi: abi, isPreferred: true})
			case name == "App" && filepath.Base(cur) == "App.framework":
				cands = append(cands, dirCand{absPath: full, relPath: rel, abi: "ios", isPreferred: true})
			case name == "App" && isMacOSFrameworkVersionDir(cur):
				cands = append(cands, dirCand{absPath: full, relPath: rel, abi: "macos", isPreferred: true})
			}
		}
	}
	walk(root, "", 0)
	return cands, notes
}

// isMacOSFrameworkVersionDir matches .../App.framework/Versions/<V>.
func isMacOSFrameworkVersionDir(dir string) bool {
	versions := filepath.Dir(dir)
	return filepath.Base(versions) == "Versions" && filepath.Base(filepath.Dir(versions)) == "App.framework"
}

// dirFlutterAssets collects the metadata entries of the known flutter_assets
// directories and reports whether any holds Flutter's JIT kernel_blob.bin.
func dirFlutterAssets(root string) (assets flutterAssetEntries, hasKernelBlob bool) {
	for _, layout := range dirAssetLayouts {
		for _, relDir := range expandDirLayout(root, layout, true) {
			dir := filepath.Join(root, filepath.FromSlash(relDir))
			if info, err := os.Lstat(filepath.Join(dir, "kernel_blob.bin")); err == nil && info.Mode().IsRegular() {
				hasKernelBlob = true
			}
			for _, name := range []string{"NOTICES.Z", "NOTICES", "AssetManifest.bin", "AssetManifest.json"} {
				slot := assets.claim(name)
				if slot == nil {
					continue
				}
				full := filepath.Join(dir, name)
				if _, err := os.Lstat(full); err != nil {
					continue
				}
				*slot = &metadataEntry{
					name: relDir + "/" + name,
					read: func(maxBytes int64) ([]byte, error) { return readRegularBounded(full, maxBytes) },
				}
			}
		}
	}
	return assets, hasKernelBlob
}
