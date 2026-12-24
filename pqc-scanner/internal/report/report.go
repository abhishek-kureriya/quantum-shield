// Package report builds PQC readiness summaries and renders them.
package report

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"sort"
	"strings"

	"github.com/abhishek-kureriya/quantum-shield/pqc-scanner/internal/model"
)

type Summary struct {
	Total          int                `json:"total"`
	ByRisk         map[model.Risk]int `json:"by_risk"`
	BySource       map[string]int     `json:"by_source"`
	ReadinessScore int                `json:"readiness_score"`
}

type Report struct {
	Summary  Summary         `json:"summary"`
	Findings []model.Finding `json:"findings"`
}

func Build(items []model.Finding) Report {
	s := Summary{Total: len(items), ByRisk: map[model.Risk]int{}, BySource: map[string]int{}}
	for _, f := range items {
		s.ByRisk[f.Risk]++
		s.BySource[f.Source]++
	}
	if s.Total > 0 {
		s.ReadinessScore = 100 * s.ByRisk[model.Safe] / s.Total
	}
	sorted := append([]model.Finding{}, items...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Risk.Severity() > sorted[j].Risk.Severity() })
	return Report{s, sorted}
}

func HasVulnerable(items []model.Finding) bool {
	for _, f := range items {
		if f.Risk == model.Vulnerable {
			return true
		}
	}
	return false
}

func Render(w io.Writer, items []model.Finding, format string) error {
	r := Build(items)
	switch format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	case "text":
		fmt.Fprintf(w, "PQC readiness: %d%%  (%d findings: %d vulnerable, %d weakened, %d safe)\n\n",
			r.Summary.ReadinessScore, r.Summary.Total, r.Summary.ByRisk[model.Vulnerable],
			r.Summary.ByRisk[model.Weakened], r.Summary.ByRisk[model.Safe])
		for _, f := range r.Findings {
			fmt.Fprintf(w, "[%-18s] %-28s %-13s %s\n", f.Risk, f.Algorithm, f.Category, f.Location)
		}
		return nil
	case "html":
		var rows strings.Builder
		for _, f := range r.Findings {
			fmt.Fprintf(&rows, "<tr class=%q><td>%s<td>%s<td>%s<td>%s<td>%s<td>%s</tr>", f.Risk,
				html.EscapeString(f.Source), html.EscapeString(f.Location), html.EscapeString(f.Category),
				html.EscapeString(f.Algorithm), html.EscapeString(string(f.Risk)), html.EscapeString(f.Recommendation))
		}
		fmt.Fprintf(w, `<!doctype html><meta charset=utf-8><title>PQC Report</title>
<style>body{font:14px sans-serif;margin:2em}table{border-collapse:collapse;width:100%%}
td,th{border:1px solid #ccc;padding:4px 8px;text-align:left}
.quantum-vulnerable{background:#fdd}.quantum-weakened{background:#ffe9c4}.quantum-safe{background:#dfd}</style>
<h1>QuantumShield PQC Readiness Report</h1><p>Readiness score: <b>%d%%</b> &mdash; %d findings</p>
<table><tr><th>Source<th>Location<th>Category<th>Algorithm<th>Risk<th>Recommendation</tr>%s</table>`,
			r.Summary.ReadinessScore, r.Summary.Total, rows.String())
		return nil
	}
	return fmt.Errorf("unsupported format: %s", format)
}
