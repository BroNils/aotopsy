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
	"regexp"
	"slices"
	"strings"
	"sync"

	"aotopsy/tools/semoracle"
	"aotopsy/tools/semoracle/facts"
)

// The populations.
const (
	BW      = "bw"
	Wide    = "wide"
	HeldOut = "held-out"
)

// Populations are all, in the order in which they are reported.
var Populations = []string{BW, Wide, HeldOut}

// Binary is one binary of a population.
type Binary struct {
	Sample      string // the file's name without .so
	Path        string
	SHA256      string
	Populations []string // whose functions are taken from it
}

// Quota is how many functions of a sample are in the populations that are drawn.
type Quota struct{ Wide, HeldOut int }

// QuotaOf is the quota of a sample in the quick tier, or in the full one. Of the sizes there
// is a reason for each in docs/rsi/plans/M2-oracle-breadth.md, decisions 1 and 2.
func QuotaOf(sample string, all bool) Quota {
	quick, full := Quota{Wide: 20, HeldOut: 8}, Quota{Wide: 60, HeldOut: 20}
	switch {
	case strings.Contains(sample, "-cmp-"): // of a version that wide does not have
		quick, full = Quota{HeldOut: 40}, Quota{HeldOut: 100}
	case IsRealApp(sample):
		quick, full = Quota{Wide: 60, HeldOut: 20}, Quota{Wide: 200, HeldOut: 50}
	}
	if all {
		return full
	}
	return quick
}

// IsRealApp reports whether a sample is an app of somebody else, of which nothing may be
// shown: no name, no address and no string (RULES.md R17).
func IsRealApp(sample string) bool { return strings.Contains(sample, "-sampleapp") }

// QuickBW reports whether a binary of bw is in the quick tier. Its eight versions show 310 of
// the 318 combinations of function, architecture, verdict and reason.
func QuickBW(sample string) bool {
	version, _, _ := strings.Cut(strings.TrimPrefix(sample, "dart-"), "-")
	return slices.Contains([]string{"2.10.0", "2.12.0", "2.13.0", "2.19.0", "3.0.5", "3.4.3", "3.13.0", "3.14.0"}, version)
}

var mixinNumber = regexp.MustCompile(`_MixinApplication\d+`)

// acrossVersions is a name without the number that a mixin application has got in one build.
func acrossVersions(name string) string {
	return mixinNumber.ReplaceAllString(name, "_MixinApplication")
}

// outermost is the name of the function of the source that the code called name comes from, of
// a name as facts.Func has it: Class.member, member or new Class.constructor, with the closures
// and local functions behind it that lead to the code, and an async or generator body. The
// forwarder dyn:member belongs to member.
//
// member.helper looks like Class.member. What begins with a small letter is taken for a member,
// unless it is one of the classes that do. Compared with the parents that the snapshots of wide
// and held-out give, that is wrong for 12 of 336 thousand functions, all with obfuscated names,
// and for one constructor that is called GlyphInfo.GlyphInfo._ in 24 binaries.
func outermost(name string) string {
	name, isNew := strings.CutPrefix(strings.ReplaceAll(name, "dyn:", ""), "new ")
	parts := strings.Split(name, ".")
	first := strings.TrimLeft(parts[0], "_")
	hasClass := !strings.Contains(parts[0], ":") && first != "" &&
		(first[0] < 'a' || first[0] > 'z' || slices.Contains([]string{"int", "double", "num", "bool"}, parts[0]))
	keep := 1
	if len(parts) > 1 && (hasClass || isNew) && !strings.HasPrefix(parts[1], "<anonymous") {
		keep = 2
	}
	if name = strings.Join(parts[:keep], "."); isNew {
		name = "new " + name
	}
	return name
}

var neverHeldOut = sync.OnceValue(func() map[string]bool {
	out := map[string]bool{}
	for line := range strings.Lines(semoracle.NeverHeldOut) {
		out[outermost(acrossVersions(strings.TrimSpace(line)))] = true
	}
	return out
})

// IsHeldOut reports whether the function that the snapshot calls name belongs to held-out. The
// hash of the name decides, so it does in every version: the same source function must not be
// tuned on in one sample and held out in another. A closure goes with the function that it
// stands in (outermost), since the text of the one shows the other. A function without a name
// never is held out, nor is one whose name somebody has read already.
func IsHeldOut(name string) bool {
	name = outermost(acrossVersions(name))
	return name != "" && !neverHeldOut()[name] && sha256.Sum256([]byte("held-out " + name))[0] < 32
}

// Rank orders the functions of a sample by chance, but always in the same way. It may not be
// shown of a function that is hidden: whoever tries out all addresses has its address.
func Rank(sample string, va uint64) uint64 { return hash64(fmt.Appendf(nil, "%s %#x", sample, va)) }

// hiddenKey stands for a function that may not be named. It has the hash of the code in it, so
// that only somebody with the binary finds the function.
func hiddenKey(sample string, fn facts.Func) string {
	return fmt.Sprintf("#%016x", hash64(append(fmt.Appendf(nil, "%s %#x ", sample, fn.VA), fn.Code...)))
}

// hash64 is the head of the SHA-256 of text.
func hash64(text []byte) (head uint64) {
	hash := sha256.Sum256(text)
	for _, b := range hash[:8] {
		head = head<<8 | uint64(b)
	}
	return head
}

// Choose draws the functions of a sample: the first ones by Rank, up to the quota. A smaller
// quota gives the head of what a larger one does. The caller has taken out the stubs.
func Choose(sample string, funcs []facts.Func, q Quota) (wide, heldOut []facts.Func) {
	ranks := make(map[uint64]uint64, len(funcs))
	for _, f := range funcs {
		ranks[f.VA] = Rank(sample, f.VA)
	}
	ranked := slices.SortedFunc(slices.Values(funcs), func(a, b facts.Func) int {
		return cmp.Or(cmp.Compare(ranks[a.VA], ranks[b.VA]), cmp.Compare(a.VA, b.VA))
	})
	for _, f := range ranked {
		switch held := IsHeldOut(f.Name); {
		case held && len(heldOut) < q.HeldOut:
			heldOut = append(heldOut, f)
		case !held && len(wide) < q.Wide:
			wide = append(wide, f)
		}
	}
	return wide, heldOut
}

// Dir is where the binaries of a population lie: in a directory of the repository, or under
// ~/dev on the machine that has built them.
func Dir(population, sample string) string {
	switch {
	case strings.Contains(sample, "-bw-"), strings.Contains(sample, "-cmp-"):
		return "~/dev/rsi_samples"
	case population == BW:
		return "~/dev/backward_gt/out"
	}
	return "samples"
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
// missing, that is not the pinned one, or that has no pin. If the directories are mixed, they
// hold other binaries as well, as samples/ does. Otherwise only binaries for ARM32, and those
// whose name has -cmp-, may lie there too.
func Find(pins map[string]string, dirs []string, mixed bool) (found []Binary, problems []string) {
	seen := map[string]bool{}
	for _, dir := range dirs {
		files, err := os.ReadDir(dir)
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		for _, file := range files {
			name, path := file.Name(), filepath.Join(dir, file.Name())
			pin := pins[name]
			isOther := mixed || !strings.HasSuffix(name, ".so") || strings.HasSuffix(name, "-arm32.so") || strings.Contains(name, "-cmp-")
			if pin == "" && isOther {
				continue
			}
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
