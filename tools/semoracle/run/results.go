package run

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"aotopsy/tools/semoracle/judge"
)

// sorted is what may be shown of results, by sample and address.
func sorted(results []Result) []Result {
	out := make([]Result, len(results))
	for n, r := range results {
		out[n] = r.public()
	}
	slices.SortStableFunc(out, func(a, b Result) int {
		return cmp.Or(cmp.Compare(a.Sample, b.Sample), cmp.Compare(a.VA, b.VA), cmp.Compare(a.ID, b.ID))
	})
	return out
}

// WriteResults writes one line of JSON for each result, by sample and address. It writes
// nothing if one is of held-out.
func WriteResults(w io.Writer, results []Result) error {
	if slices.ContainsFunc(results, func(r Result) bool { return r.Population == HeldOut }) {
		return errors.New("results of held-out are not written")
	}
	out := json.NewEncoder(w)
	out.SetEscapeHTML(false)
	for _, r := range sorted(results) {
		if err := out.Encode(r); err != nil {
			return err
		}
	}
	return nil
}

// ReadResults reads what WriteResults has written.
func ReadResults(r io.Reader) ([]Result, error) {
	in := json.NewDecoder(r)
	in.DisallowUnknownFields()
	var out []Result
	for {
		var next Result
		switch err := in.Decode(&next); {
		case errors.Is(err, io.EOF):
			return out, nil
		case err != nil:
			return nil, err
		}
		out = append(out, next)
	}
}

func archOf(sample string) string { return sample[strings.LastIndexByte(sample, '-')+1:] }

// Summary counts results by architecture and verdict, gives the ten most frequent reasons
// and the share of functions that the oracle can say something about. Of held-out it gives
// the totals by verdict alone.
func Summary(results []Result) string {
	const total = "total"
	counts := map[string]map[judge.Verdict]int{total: {}}
	reasons := map[string]int{}
	judged := 0
	for _, r := range sorted(results) {
		arch := archOf(r.Sample)
		if r.Population == HeldOut {
			arch = total
		} else if counts[arch] == nil {
			counts[arch] = map[judge.Verdict]int{}
		}
		v := r.Finding.Verdict
		if arch != total {
			counts[arch][v]++
		}
		counts[total][v]++
		if r.Finding.Reason != "" {
			reasons[string(v)+" "+r.Finding.Reason]++
		}
		if v != judge.Unmodelled && v != judge.Unreadable {
			judged++
		}
	}

	var out strings.Builder
	fmt.Fprintf(&out, "%-8s", "")
	for _, v := range judge.Verdicts {
		fmt.Fprintf(&out, "%12s", v)
	}
	fmt.Fprintf(&out, "%12s\n", "all")
	archs := make([]string, 0, len(counts))
	for arch := range counts {
		if arch != total {
			archs = append(archs, arch)
		}
	}
	slices.Sort(archs)
	for _, arch := range append(archs, total) {
		fmt.Fprintf(&out, "%-8s", arch)
		all := 0
		for _, v := range judge.Verdicts {
			all += counts[arch][v]
			fmt.Fprintf(&out, "%12d", counts[arch][v])
		}
		fmt.Fprintf(&out, "%12d\n", all)
	}

	names := make([]string, 0, len(reasons))
	for reason := range reasons {
		names = append(names, reason)
	}
	slices.SortFunc(names, func(a, b string) int { return cmp.Or(reasons[b]-reasons[a], cmp.Compare(a, b)) })
	if len(names) > 0 {
		out.WriteString("\nlargest reasons\n")
	}
	for _, reason := range names[:min(10, len(names))] {
		fmt.Fprintf(&out, "%6d  %s\n", reasons[reason], reason)
	}
	fmt.Fprintf(&out, "\nneither unmodelled nor unreadable: %d of %d", judged, len(results))
	if len(results) > 0 {
		fmt.Fprintf(&out, ", %.1f%%", 100*float64(judged)/float64(len(results)))
	}
	out.WriteString("\n")
	return out.String()
}
