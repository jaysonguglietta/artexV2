// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Input bundles what the report needs.
type Input struct {
	Title            string
	Goal             string
	GeneratedAt      time.Time
	AssetCounts      map[string]int
	Findings         []*db.Node
	Facts            []*db.Node
	TaskStatus       string
	Description      string
	DetailedFindings []*db.DBFinding
}

type findingView struct {
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	PoC       string
	Report    string
	Status    string
	ID        int64
	Stale     bool
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass string `json:"vulnclass"`
		Name      string `json:"name"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Evidence  struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{VulnClass: p.VulnClass, Name: p.Name, Severity: p.Severity, Summary: p.Summary, PoC: p.Evidence.PoC}
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "informational": 4, "": 4}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Security assessment report: %s\n\n", plain(nz(in.Title, "Untitled task")))
	fmt.Fprintf(&b, "- **Task objective**: %s\n", plain(nz(in.Goal, "(not specified)")))
	fmt.Fprintf(&b, "- **Generated at**: %s\n\n", in.GeneratedAt.UTC().Format(time.RFC3339))

	// summary
	fmt.Fprintf(&b, "## Summary\n\n")
	total, confirmed := len(in.Findings), len(in.Findings)
	if in.DetailedFindings != nil {
		total = len(in.DetailedFindings)
		confirmed = 0
		for _, f := range in.DetailedFindings {
			if f.Status == db.FindingConfirmed {
				confirmed++
			}
		}
	}
	fmt.Fprintf(&b, "- Recorded findings: **%d**\n- Confirmed findings: **%d**\n", total, confirmed)
	fmt.Fprintf(&b, "- Assets: ")
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n")

	if total > 0 {
		b.WriteString("### Severity overview\n\n| Severity | Recorded | Confirmed |\n| --- | ---: | ---: |\n")
		for _, severity := range []string{"critical", "high", "medium", "low", "info"} {
			count, verified := 0, 0
			if in.DetailedFindings != nil {
				for _, f := range in.DetailedFindings {
					if f.Severity == severity || severity == "info" && (f.Severity == "" || f.Severity == "informational") {
						count++
						if f.Status == db.FindingConfirmed {
							verified++
						}
					}
				}
			} else {
				for _, n := range in.Findings {
					f := parseFinding(n)
					if f.Severity == severity {
						count++
						verified++
					}
				}
			}
			fmt.Fprintf(&b, "| %s | %d | %d |\n", strings.ToUpper(severity), count, verified)
		}
		b.WriteString("\nPrioritize confirmed critical/high findings, then validate pending findings and apply the specific fixes below. Disposition is an operator triage label; evidence and exploitability still require review.\n\n")
	}
	b.WriteString(renderWebsitePlan(in.Description, in.Facts))
	fmt.Fprintf(&b, "## Testing status and limitations\n\n")
	if in.TaskStatus != "" {
		fmt.Fprintf(&b, "- Recorded task status: %s\n", in.TaskStatus)
	}
	b.WriteString("A completed task and zero confirmed findings do not establish that testing succeeded or that the target is secure. Review execution details for successful target responses and any blocked operations.\n\n")
	if len(in.Facts) == 0 {
		b.WriteString("No recorded observations were available for this report. Testing coverage is unverified.\n\n")
	} else {
		b.WriteString("### Recorded observations\n\nThe following are agent-recorded summaries, not independent verification. They may describe blocked or incomplete checks. Up to 50 observations are included.\n\n")
		for _, fact := range in.Facts {
			var payload struct {
				Summary  string `json:"summary"`
				Detail   string `json:"detail"`
				Evidence string `json:"evidence"`
			}
			if fact != nil && json.Unmarshal(fact.Payload, &payload) == nil && strings.TrimSpace(payload.Summary) != "" {
				fmt.Fprintf(&b, "#### Observation #%d\n\n%s\n\n", fact.ID, plain(payload.Summary))
				if payload.Detail != "" {
					b.WriteString(literalBlock(payload.Detail))
				}
				if payload.Evidence != "" {
					b.WriteString("**Recorded evidence:**\n\n")
					b.WriteString(literalBlock(payload.Evidence))
				}
			}
		}
		b.WriteString("\n")
	}
	// findings
	fmt.Fprintf(&b, "## Findings\n\n")
	if total == 0 {
		b.WriteString("_No vulnerabilities were confirmed in this assessment._\n\n")
	} else {
		fs := make([]findingView, 0, total)
		if in.DetailedFindings != nil {
			for _, f := range in.DetailedFindings {
				fs = append(fs, findingView{VulnClass: f.VulnClass, Name: f.Name, Severity: f.Severity, Summary: f.Summary, PoC: f.Evidence, Report: f.Report, Status: f.Status, ID: f.ID, Stale: f.Report != "" && f.ReportEvidenceVersion != f.EvidenceVersion})
			}
		} else {
			for _, n := range in.Findings {
				fs = append(fs, parseFinding(n))
			}
		}
		sort.SliceStable(fs, func(i, j int) bool { return severityOrder(fs[i].Severity) < severityOrder(fs[j].Severity) })
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), plain(nz(f.Name, nz(f.VulnClass, "Unclassified"))))
			fmt.Fprintf(&b, "%s\n\n", plain(nz(f.Summary, "")))
			if f.Status != "" {
				fmt.Fprintf(&b, "- **Disposition:** %s\n- **Finding record:** #%d\n\n", plain(f.Status), f.ID)
			}
			if f.PoC != "" {
				b.WriteString("**PoC / Evidence:**\n\n")
				b.WriteString(literalBlock(f.PoC))
			}
			b.WriteString("#### Detailed analysis, attacker impact and remediation\n\n")
			if f.Report != "" {
				if f.Stale {
					b.WriteString("**Evidence changed since this analysis was written. Revalidate the report before relying on it.**\n\n")
				}
				b.WriteString(f.Report + "\n\n")
			} else {
				b.WriteString("A detailed finding report has not been saved yet. Attacker prerequisites, attack impact, reproduction, root cause, remediation and retest instructions are not documented for this finding. Review the saved evidence; do not infer an exploit from the title alone.\n\n")
			}
		}
	}

	return b.String()
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}

func severityOrder(value string) int {
	if rank, ok := sevRank[value]; ok {
		return rank
	}
	return 5
}
