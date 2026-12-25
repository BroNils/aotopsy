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
//	damage     `old => new`, what to replace, once, in the text of undamaged. The file has
//	           no text and no function then, and each such line is a case, with the name of
//	           the file and a number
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

// caseFile is a file of cases.
type caseFile struct {
	Case             // without a Sample
	samples, damages []string
}

// ReadCases reads all *.txt files of a directory, in order.
func ReadCases(dir fs.FS) ([]Case, error) {
	names, err := fs.Glob(dir, "*.txt")
	if err != nil {
		return nil, err
	}
	files := map[string]caseFile{}
	for _, name := range names {
		content, err := fs.ReadFile(dir, name)
		if err != nil {
			return nil, err
		}
		f, err := readCase(string(content))
		if err != nil {
			return nil, fmt.Errorf("self-test case %s: %w", name, err)
		}
		f.Name = strings.TrimSuffix(name, ".txt")
		files[f.Name] = f
	}
	var out []Case
	for _, name := range names {
		f := files[strings.TrimSuffix(name, ".txt")]
		cases, err := f.cases(files)
		if err != nil {
			return nil, fmt.Errorf("self-test case %s: %w", name, err)
		}
		out = append(out, cases...)
	}
	return out, nil
}

func readCase(content string) (caseFile, error) {
	var c caseFile
	header, body, ok := strings.Cut(content, "\n---\n")
	if !ok {
		return c, fmt.Errorf("no line --- between header and text")
	}
	c.Text = body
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
			c.samples = strings.Fields(value)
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
		case "damage":
			if c.damages = append(c.damages, value); !strings.Contains(value, " => ") {
				err = fmt.Errorf("no => in %q", value)
			}
		case "code":
			for _, word := range strings.Fields(value) {
				var w uint64
				if w, err = strconv.ParseUint(word, 16, 32); err != nil {
					break
				}
				c.Code = append(c.Code, uint32(w))
			}
		default:
			return c, fmt.Errorf("unknown key %s", key)
		}
		if err != nil {
			return c, fmt.Errorf("%s: %w", key, err)
		}
	}
	switch {
	case len(c.samples) == 0:
		return c, fmt.Errorf("no sample")
	case len(c.damages) > 0 && c.Undamaged == "":
		return c, fmt.Errorf("damage, and no undamaged text")
	case c.Func == "" && len(c.damages) == 0:
		return c, fmt.Errorf("no function")
	case (strings.TrimSpace(c.Text) == "") != (len(c.damages) > 0):
		return c, fmt.Errorf("there has to be either a text or damage")
	case !slices.Contains([]judge.Verdict{judge.Differs, judge.Unmodelled, judge.Unreadable, judge.Honest, judge.Thin, judge.Equal}, c.Verdict):
		return c, fmt.Errorf("verdict %q is none", c.Verdict)
	case slices.Contains(c.samples, synthetic) != (len(c.Code) > 0):
		return c, fmt.Errorf("code belongs to the sample %s", synthetic)
	}
	return c, nil
}

// cases are those of a file, which may be made from another one.
func (c caseFile) cases(files map[string]caseFile) ([]Case, error) {
	var out []Case
	add := func(x Case) {
		for _, x.Sample = range c.samples {
			out = append(out, x)
		}
	}
	if len(c.damages) == 0 {
		add(c.Case)
		return out, nil
	}
	right, ok := files[c.Undamaged]
	switch {
	case !ok:
		return nil, fmt.Errorf("no case %s", c.Undamaged)
	case len(right.damages) > 0:
		return nil, fmt.Errorf("%s is made of damages of itself", c.Undamaged)
	}
	for n, d := range c.damages {
		from, to, _ := strings.Cut(d, " => ")
		x := c.Case
		x.Name, x.Func, x.Text = fmt.Sprintf("%s-%d", c.Name, n+1), right.Func, strings.Replace(right.Text, from, to, 1)
		if x.Text == right.Text {
			return nil, fmt.Errorf("%q is not in the text of %s", from, c.Undamaged)
		}
		add(x)
	}
	return out, nil
}
