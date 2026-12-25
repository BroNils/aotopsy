package run

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"aotopsy/tools/semoracle/judge"
)

// verdicts are all there are, in the order of tools/semoracle/RULES.md.
var verdicts = []judge.Verdict{judge.Differs, judge.Unmodelled, judge.Unreadable, judge.Honest, judge.Thin, judge.Equal}

func sorted(results []Result) []Result {
	return slices.SortedStableFunc(slices.Values(results), func(a, b Result) int {
		return cmp.Or(cmp.Compare(a.Sample, b.Sample), cmp.Compare(a.VA, b.VA))
	})
}

// WriteResults writes one line of JSON for each result, by sample and address.
func WriteResults(w io.Writer, results []Result) error {
	out := json.NewEncoder(w)
	out.SetEscapeHTML(false)
	for _, r := range sorted(results) {
		if err := out.Encode(r); err != nil {
			return err
		}
	}
	return nil
}

// Summary counts results by architecture and verdict, gives the ten most frequent reasons
// and the share of functions that the oracle can say something about.
func Summary(results []Result) string {
	const total = "total"
	counts := map[string]map[judge.Verdict]int{total: {}}
	reasons := map[string]int{}
	judged := 0
	for _, r := range results {
		arch := r.Sample[strings.LastIndexByte(r.Sample, '-')+1:]
		if counts[arch] == nil {
			counts[arch] = map[judge.Verdict]int{}
		}
		v := r.Finding.Verdict
		counts[arch][v]++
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
	for _, v := range verdicts {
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
		for _, v := range verdicts {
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
	out.WriteString("\nlargest reasons\n")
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
