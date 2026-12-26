package run

import (
	"bufio"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Binary is one binary of a population.
type Binary struct {
	Sample string // the file's name without .so
	Path   string
	SHA256 string
}

// ReadPins reads the hashes of a population's binaries, by file name, from the output of
// sha256sum.
func ReadPins(r io.Reader) (map[string]string, error) {
	pins := map[string]string{}
	lines := bufio.NewScanner(r)
	for lines.Scan() {
		hash, name, ok := strings.Cut(lines.Text(), "  ")
		raw, err := hex.DecodeString(hash)
		if !ok || err != nil || len(raw) != sha256.Size || name != filepath.Base(name) {
			return nil, fmt.Errorf("%q is not a hash and a file name", lines.Text())
		}
		if pins[name] != "" {
			return nil, fmt.Errorf("two hashes for %s", name)
		}
		pins[name] = hash
	}
	if err := lines.Err(); err != nil {
		return nil, err
	}
	if len(pins) == 0 {
		return nil, errors.New("no binaries")
	}
	return pins, nil
}

// Find looks for the pinned binaries in dirs. Each problem names the file: a binary that is
// missing, that is not the pinned one, or that has no pin. Binaries for ARM32, and those
// whose name has -cmp-, belong to no population of this milestone and may lie there too.
func Find(pins map[string]string, dirs []string) (found []Binary, problems []string) {
	seen := map[string]bool{}
	for _, dir := range dirs {
		files, err := os.ReadDir(dir)
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		for _, file := range files {
			name, path := file.Name(), filepath.Join(dir, file.Name())
			if !strings.HasSuffix(name, ".so") || strings.HasSuffix(name, "-arm32.so") || strings.Contains(name, "-cmp-") {
				continue
			}
			pin := pins[name]
			if pin == "" || seen[name] {
				problems = append(problems, "extra binary "+path)
				continue
			}
			seen[name] = true
			hash, err := hashFile(path)
			switch {
			case err != nil:
				problems = append(problems, err.Error())
			case hash != pin:
				problems = append(problems, fmt.Sprintf("changed binary %s: its hash is %s, not %s", path, hash, pin))
			default:
				found = append(found, Binary{Sample: strings.TrimSuffix(name, ".so"), Path: path, SHA256: hash})
			}
		}
	}
	for name := range pins {
		if !seen[name] {
			problems = append(problems, fmt.Sprintf("missing binary %s in %s", name, strings.Join(dirs, " and ")))
		}
	}
	slices.SortFunc(found, func(a, b Binary) int { return cmp.Compare(a.Sample, b.Sample) })
	slices.Sort(problems)
	return found, problems
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
