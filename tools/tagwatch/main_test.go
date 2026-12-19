package main

import (
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"testing"
)

func TestParseVMSnapshotFilesIgnoresCommentsAndBracketsInComments(t *testing.T) {
	py := `
VM_SNAPSHOT_FILES = [
    'app_snapshot.cc', # [keep in sync with BUILD.gn]
    # 'commented_out.cc', [ignored]
    "object.h", # inline comment
]
`
	got, err := parseVMSnapshotFiles(py)
	if err != nil {
		t.Fatalf("parseVMSnapshotFiles: %v", err)
	}
	if len(got) != 2 || got[0] != "app_snapshot.cc" || got[1] != "object.h" {
		t.Fatalf("got %v, want [app_snapshot.cc object.h]", got)
	}
}

func TestValidateRelPathRejectsUnsafeInputs(t *testing.T) {
	for _, bad := range []string{"", "/etc/passwd", "../secret", "a/./b", "a//b", "a\\b", "a:b", "a\nb"} {
		if err := validateRelPath(bad); err == nil {
			t.Errorf("validateRelPath(%q) succeeded, want error", bad)
		}
	}
	for _, good := range []string{"app_snapshot.cc", "runtime/vm/object.h"} {
		if err := validateRelPath(good); err != nil {
			t.Errorf("validateRelPath(%q) failed: %v", good, err)
		}
	}
}

func TestParseTripleStrictRejectsMalformedAndOverflow(t *testing.T) {
	for _, bad := range []string{"", "3.14", "v3.14.0", "3.14.0-1.0.dev", "999999999999999999999999.0.0"} {
		if _, err := parseTripleStrict(bad); err == nil {
			t.Errorf("parseTripleStrict(%q) succeeded, want error", bad)
		}
	}
	got, err := parseTripleStrict("3.14.4")
	if err != nil || got != [3]int{3, 14, 4} {
		t.Fatalf("parseTripleStrict(3.14.4) = (%v, %v)", got, err)
	}
}

func TestInspectTagsClassifiesKnownAndNew(t *testing.T) {
	files := map[string]map[string]string{
		"3.14.0": {
			"tools/make_version.py": "VM_SNAPSHOT_FILES = ['a.cc', 'b.h']\n",
			"runtime/vm/a.cc":       "alpha",
			"runtime/vm/b.h":        "beta",
		},
		"3.15.0": {
			"tools/make_version.py": "VM_SNAPSHOT_FILES = ['a.cc', 'b.h']\n",
			"runtime/vm/a.cc":       "alpha-new",
			"runtime/vm/b.h":        "beta",
		},
	}
	fetcher := func(tag, rel string) ([]byte, error) {
		if m, ok := files[tag]; ok {
			if body, ok2 := m[rel]; ok2 {
				return []byte(body), nil
			}
		}
		return nil, fmt.Errorf("missing %s:%s", tag, rel)
	}
	h314 := md5.Sum([]byte("alphabeta"))
	knownHash := hex.EncodeToString(h314[:])
	known := map[string]string{knownHash: "3.14.0"}

	res := inspectTags([]string{"3.14.0", "3.15.0"}, fetcher, known)
	if len(res) != 2 {
		t.Fatalf("len = %d, want 2", len(res))
	}
	if !res[0].Known || res[0].MappedLabel != "3.14.0" || res[0].SnapshotHash != knownHash || res[0].FileCount != 2 {
		t.Fatalf("unexpected 3.14.0 result: %+v", res[0])
	}
	if res[1].Known || res[1].Error != "" || res[1].SnapshotHash == knownHash {
		t.Fatalf("expected 3.15.0 to be reported NEW, got: %+v", res[1])
	}
}

func TestFilterAndSortStableTags(t *testing.T) {
	raw := []string{
		"3.14.0-1.0.dev",
		"3.14.4",
		"3.14.0",
		"3.9.2",
		"3.13.0",
		"3.13.7",
		"3.14.0", // dup
		"4.0.0",
	}
	got := filterAndSortStableTags(raw, "3.13.0")
	want := []string{"3.13.0", "3.13.7", "3.14.0", "3.14.4", "4.0.0"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d]=%q want %q", i, got[i], want[i])
		}
	}
}
