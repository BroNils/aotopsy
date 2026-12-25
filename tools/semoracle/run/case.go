package run

import (
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"

	"aotopsy/tools/semoracle/judge"
)

// Case is one case of the self-test: a function, a text for it that is known to be right or
// wrong, and what the oracle has to say about that. A file of cases has a header of `key:
// value` lines, a line `---`, and the text. Lines of the header that begin with # are
// comments. The keys are
//
//	sample     the samples in which the function is looked up, each a case of its own, or
//	           "synthetic" for a function made of the words in code
//	function   its name, as facts.Func has it
//	verdict    the verdict, and optionally
//	reason     the reason and
//	line       the line of the text, from 1
//	undamaged  the case with the right text that this one is made from
//	code       ARM64 words, in hexadecimal, of the function f at 0x1000, which can call the
//	           function g at 0x2000
type Case struct {
	Name, Sample, Func string
	Verdict            judge.Verdict
	Reason             string
	Line               int
	Undamaged          string
	Code               []uint32
	Text               string
}

const synthetic = "synthetic"

// IsSynthetic reports whether the case brings its own code.
func (c Case) IsSynthetic() bool { return c.Sample == synthetic }

// ReadCases reads all *.txt files of a directory, in order.
func ReadCases(dir fs.FS) ([]Case, error) {
	names, err := fs.Glob(dir, "*.txt")
	if err != nil {
		return nil, err
	}
	var out []Case
	for _, name := range names {
		content, err := fs.ReadFile(dir, name)
		if err != nil {
			return nil, err
		}
		found, err := readCase(strings.TrimSuffix(name, ".txt"), string(content))
		if err != nil {
			return nil, fmt.Errorf("self-test case %s: %w", name, err)
		}
		out = append(out, found...)
	}
	return out, nil
}

func readCase(name, content string) ([]Case, error) {
	c := Case{Name: name}
	header, body, ok := strings.Cut(content, "\n---\n")
	if !ok {
		return nil, fmt.Errorf("no line --- between header and text")
	}
	c.Text = body
	var samples []string
	for line := range strings.Lines(header) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		key, value, _ := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		var err error
		switch key {
		case "sample":
			samples = strings.Fields(value)
		case "function":
			c.Func = value
		case "verdict":
			c.Verdict = judge.Verdict(value)
		case "reason":
			c.Reason = value
		case "line":
			c.Line, err = strconv.Atoi(value)
		case "undamaged":
			c.Undamaged = value
		case "code":
			for _, word := range strings.Fields(value) {
				var w uint64
				if w, err = strconv.ParseUint(word, 16, 32); err != nil {
					break
				}
				c.Code = append(c.Code, uint32(w))
			}
		default:
			return nil, fmt.Errorf("unknown key %s", key)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
	}
	switch {
	case len(samples) == 0:
		return nil, fmt.Errorf("no sample")
	case c.Func == "":
		return nil, fmt.Errorf("no function")
	case !slices.Contains([]judge.Verdict{judge.Differs, judge.Unmodelled, judge.Unreadable, judge.Honest, judge.Thin, judge.Equal}, c.Verdict):
		return nil, fmt.Errorf("verdict %q is none", c.Verdict)
	case slices.Contains(samples, synthetic) != (len(c.Code) > 0):
		return nil, fmt.Errorf("code belongs to the sample %s", synthetic)
	}
	var out []Case
	for _, sample := range samples {
		c.Sample = sample
		out = append(out, c)
	}
	return out, nil
}
