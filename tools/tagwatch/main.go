// Command tagwatch inspects dart-lang/sdk release tags, computes each tag's
// exact 32-char MD5 snapshot version hash from tools/make_version.py's
// VM_SNAPSHOT_FILES list, and diffs it against snapshot.KnownVersionHashes().
//
// Usage:
//
//	go run ./tools/tagwatch --mirror ~/dev/.dartsdk-mirror.git --min 3.12.0
//	go run ./tools/tagwatch --mirror ~/dev/.dartsdk-mirror.git --tags 3.13.0,3.14.0,3.14.4 --check
//	go run ./tools/tagwatch --github --tags 3.14.0,3.14.4 --json
package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"aotopsy/internal/sdktest"
	"aotopsy/internal/snapshot"
)

const (
	maxBlobBytes    = 16 << 20 // 16 MiB cap per SDK source file
	maxTagListBytes = 8 << 20  // 8 MiB cap on tag listing output
	maxStderrBytes  = 4096
	gitShowTimeout  = 30 * time.Second
	listTagsTimeout = 60 * time.Second
)

var (
	stableTagRe    = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)$`)
	pyListBlockRe  = regexp.MustCompile(`(?s)VM_SNAPSHOT_FILES\s*=\s*\[(.*?)\]`)
	pyQuotedItemRe = regexp.MustCompile(`['"]([A-Za-z0-9_./-]+)['"]`)
)

// TagResult records the computed snapshot hash and registry match for one SDK tag.
type TagResult struct {
	Tag          string `json:"tag"`
	SnapshotHash string `json:"snapshot_hash"`
	MappedLabel  string `json:"mapped_label,omitempty"`
	Known        bool   `json:"known"`
	FileCount    int    `json:"file_count"`
	Error        string `json:"error,omitempty"`
}

// FileFetcher reads an immutable file at a specific dart-lang/sdk tag.
type FileFetcher func(tag, relPath string) ([]byte, error)

func main() {
	mirror := flag.String("mirror", defaultMirrorPath(), "path to bare dart-lang/sdk git mirror")
	useGitHub := flag.Bool("github", false, "fetch SDK files via sdktest/gh api instead of local git mirror")
	tagsFlag := flag.String("tags", "", "comma-separated exact stable Dart tags (e.g. 3.13.0,3.14.0,3.14.4)")
	minVer := flag.String("min", "3.12.0", "minimum stable Dart version when auto-discovering tags")
	asJSON := flag.Bool("json", false, "emit machine-readable JSON output")
	check := flag.Bool("check", false, "exit 1 if any inspected tag has an unregistered snapshot hash or read error")
	flag.Parse()

	if *minVer != "" {
		if _, err := parseTripleStrict(*minVer); err != nil {
			fmt.Fprintf(os.Stderr, "tagwatch: invalid --min %q: %v\n", *minVer, err)
			os.Exit(2)
		}
	}

	var (
		tags    []string
		fetcher FileFetcher
		err     error
	)
	if *useGitHub {
		fetcher = func(tag, relPath string) ([]byte, error) {
			s, err := sdktest.SDKFileAtTag(relPath, tag)
			if err != nil {
				return nil, err
			}
			return []byte(s), nil
		}
		if *tagsFlag == "" {
			tags, err = listGitHubStableTags(*minVer)
			if err != nil {
				fmt.Fprintf(os.Stderr, "tagwatch: list github tags: %v\n", err)
				os.Exit(2)
			}
		}
	} else {
		if *mirror == "" {
			fmt.Fprintln(os.Stderr, "tagwatch: --mirror path is required unless --github is set")
			os.Exit(2)
		}
		fetcher = mirrorFetcher(*mirror)
		if *tagsFlag == "" {
			tags, err = listMirrorStableTags(*mirror, *minVer)
			if err != nil {
				fmt.Fprintf(os.Stderr, "tagwatch: list mirror tags: %v\n", err)
				os.Exit(2)
			}
		}
	}

	if *tagsFlag != "" {
		for _, part := range strings.Split(*tagsFlag, ",") {
			t := strings.TrimSpace(part)
			if t == "" {
				continue
			}
			if _, err := parseTripleStrict(t); err != nil {
				fmt.Fprintf(os.Stderr, "tagwatch: invalid stable tag %q: %v\n", t, err)
				os.Exit(2)
			}
			tags = append(tags, t)
		}
	}
	if len(tags) == 0 {
		fmt.Fprintln(os.Stderr, "tagwatch: no matching stable tags found")
		os.Exit(2)
	}

	known := snapshot.KnownVersionHashes()
	results := inspectTags(tags, fetcher, known)

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(results); err != nil {
			fmt.Fprintf(os.Stderr, "tagwatch: encode json: %v\n", err)
			os.Exit(2)
		}
	} else {
		for _, r := range results {
			switch {
			case r.Error != "":
				fmt.Printf("ERROR  %-8s %s\n", r.Tag, r.Error)
			case r.Known:
				fmt.Printf("KNOWN  %-8s %s -> %s (%d files)\n", r.Tag, r.SnapshotHash, r.MappedLabel, r.FileCount)
			default:
				fmt.Printf("NEW    %-8s %s (unregistered; %d files)\n", r.Tag, r.SnapshotHash, r.FileCount)
			}
		}
	}

	if *check {
		for _, r := range results {
			if r.Error != "" || !r.Known {
				os.Exit(1)
			}
		}
	}
}

func defaultMirrorPath() string {
	if env := strings.TrimSpace(os.Getenv("AOTOPSY_DART_SDK_MIRROR")); env != "" {
		return env
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	candidate := filepath.Join(home, "dev", ".dartsdk-mirror.git")
	if _, err := os.Stat(candidate); err == nil {
		return candidate
	}
	return ""
}

type limitedBuffer struct {
	buf      bytes.Buffer
	limit    int
	exceeded bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.limit - l.buf.Len()
	if rem <= 0 {
		l.exceeded = true
		return len(p), nil
	}
	if len(p) > rem {
		l.exceeded = true
		_, _ = l.buf.Write(p[:rem])
		return len(p), nil
	}
	return l.buf.Write(p)
}

func runBoundedCommand(timeout time.Duration, maxOut int, extraEnv []string, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	stdout := &limitedBuffer{limit: maxOut}
	stderr := &limitedBuffer{limit: maxStderrBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
	if err != nil {
		msg := strings.TrimSpace(stderr.buf.String())
		if msg != "" {
			return nil, fmt.Errorf("%s: %w (%s)", name, err, msg)
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if stdout.exceeded {
		return nil, fmt.Errorf("%s: output exceeded %d byte cap", name, maxOut)
	}
	return stdout.buf.Bytes(), nil
}

func mirrorFetcher(mirrorDir string) FileFetcher {
	return func(tag, relPath string) ([]byte, error) {
		if _, err := parseTripleStrict(tag); err != nil {
			return nil, fmt.Errorf("invalid tag %q: %w", tag, err)
		}
		if err := validateRelPath(relPath); err != nil {
			return nil, err
		}
		ref := "refs/tags/" + tag + ":" + relPath
		return runBoundedCommand(gitShowTimeout, maxBlobBytes, []string{"GIT_NO_LAZY_FETCH=1"}, "git", "--git-dir="+mirrorDir, "show", ref)
	}
}

func listMirrorStableTags(mirrorDir, minVer string) ([]string, error) {
	out, err := runBoundedCommand(listTagsTimeout, maxTagListBytes, []string{"GIT_NO_LAZY_FETCH=1"}, "git", "--git-dir="+mirrorDir, "tag", "-l")
	if err != nil {
		return nil, err
	}
	return filterAndSortStableTags(strings.Split(string(out), "\n"), minVer), nil
}

func listGitHubStableTags(minVer string) ([]string, error) {
	out, err := runBoundedCommand(listTagsTimeout, maxTagListBytes, nil, "gh", "api", "--paginate", "repos/dart-lang/sdk/git/matching-refs/tags/", "--jq", ".[].ref")
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(out), "\n")
	raw := make([]string, 0, len(lines))
	for _, ln := range lines {
		raw = append(raw, strings.TrimPrefix(strings.TrimSpace(ln), "refs/tags/"))
	}
	return filterAndSortStableTags(raw, minVer), nil
}

func inspectTags(tags []string, fetch FileFetcher, known map[string]string) []TagResult {
	results := make([]TagResult, 0, len(tags))
	for _, tag := range tags {
		hash, nFiles, err := computeTagSnapshotHash(tag, fetch)
		res := TagResult{
			Tag:          tag,
			SnapshotHash: hash,
			FileCount:    nFiles,
		}
		if err != nil {
			res.Error = err.Error()
		} else if label, ok := known[hash]; ok {
			res.Known = true
			res.MappedLabel = label
		}
		results = append(results, res)
	}
	return results
}

// computeTagSnapshotHash replicates Dart SDK's tools/make_version.py
// MakeSnapshotHashString(): parses VM_SNAPSHOT_FILES from tools/make_version.py
// at the exact tag and computes the lowercase MD5 hex digest over the raw
// contents of runtime/vm/<file> in declared order.
func computeTagSnapshotHash(tag string, fetch FileFetcher) (string, int, error) {
	mkVer, err := fetch(tag, "tools/make_version.py")
	if err != nil {
		return "", 0, err
	}
	files, err := parseVMSnapshotFiles(string(mkVer))
	if err != nil {
		return "", 0, err
	}
	h := md5.New()
	for _, name := range files {
		if err := validateRelPath(name); err != nil {
			return "", 0, err
		}
		rel := "runtime/vm/" + name
		if err := validateRelPath(rel); err != nil {
			return "", 0, err
		}
		data, err := fetch(tag, rel)
		if err != nil {
			return "", 0, err
		}
		if _, err := io.Copy(h, bytes.NewReader(data)); err != nil {
			return "", 0, err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), len(files), nil
}

func parseVMSnapshotFiles(makeVersionPy string) ([]string, error) {
	// Strip Python `#` comments before matching the closing `]` so a bracket
	// inside a comment never truncates VM_SNAPSHOT_FILES.
	var uncommented strings.Builder
	uncommented.Grow(len(makeVersionPy))
	for _, line := range strings.Split(makeVersionPy, "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		uncommented.WriteString(line)
		uncommented.WriteByte('\n')
	}
	m := pyListBlockRe.FindStringSubmatch(uncommented.String())
	if m == nil {
		return nil, errors.New("VM_SNAPSHOT_FILES list not found in tools/make_version.py")
	}
	items := pyQuotedItemRe.FindAllStringSubmatch(m[1], -1)
	if len(items) == 0 {
		return nil, errors.New("VM_SNAPSHOT_FILES list is empty")
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it[1])
	}
	return out, nil
}

func validateRelPath(rel string) error {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.Contains(rel, "..") ||
		strings.ContainsAny(rel, "\\:") {
		return fmt.Errorf("unsafe relative path %q", rel)
	}
	for _, r := range rel {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("unsafe control character in relative path %q", rel)
		}
	}
	if path.Clean(rel) != rel {
		return fmt.Errorf("non-canonical relative path %q", rel)
	}
	return nil
}

func filterAndSortStableTags(raw []string, minVer string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, s := range raw {
		t := strings.TrimSpace(s)
		if _, err := parseTripleStrict(t); err != nil || seen[t] {
			continue
		}
		if minVer != "" && compareSemver(t, minVer) < 0 {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return compareSemver(out[i], out[j]) < 0 })
	return out
}

func compareSemver(a, b string) int {
	pa, _ := parseTripleStrict(a)
	pb, _ := parseTripleStrict(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func parseTripleStrict(v string) ([3]int, error) {
	var out [3]int
	m := stableTagRe.FindStringSubmatch(v)
	if m == nil {
		return out, errors.New("expected X.Y.Z stable release tag")
	}
	for i := 0; i < 3; i++ {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return out, fmt.Errorf("component %d: %w", i, err)
		}
		out[i] = n
	}
	return out, nil
}
