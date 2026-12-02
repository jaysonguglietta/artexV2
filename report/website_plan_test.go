package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestWebsitePlanDoesNotInventCoverage(t *testing.T) {
	description := `ARTEX_TEST_PLAN_V1: {"version":1,"name":"Complete","target":"https://example.com:5001/","groups":[{"id":"tls","name":"SSL & certificates"},{"id":"headers","name":"Security headers"}]}`
	raw, _ := json.Marshal(map[string]string{"summary": "[check:tls status:blocked] Certificate validation failed"})
	text := Markdown(Input{Description: description, Facts: []*db.Node{{ID: 7, Payload: raw}}, DetailedFindings: []*db.DBFinding{}})
	for _, want := range []string{"example.com:5001", "SSL &amp; certificates | blocked | Fact #7", "Security headers | Not recorded / unverified", "not an independent verification"} {
		if !strings.Contains(text, want) {
			t.Errorf("Missing %q in %s", want, text)
		}
	}
}

func TestDetailedReportPreservesImpactFixAndTriage(t *testing.T) {
	input := Input{DetailedFindings: []*db.DBFinding{{ID: 3, Name: "Frameable account page", Status: db.FindingPending, Severity: "medium", Summary: "Framing observed", Evidence: "response\n```\nnot a heading", Report: "## Attacker prerequisites\nAn authenticated victim must visit an attacker-controlled page.\n## Remediation\nSet frame-ancestors.\n## Retest\nVerify framing is denied.", EvidenceVersion: 2, ReportEvidenceVersion: 1}}}
	text := Markdown(input)
	for _, want := range []string{"Confirmed findings: **0**", "Recorded findings: **1**", "Disposition:** pending", "Attacker prerequisites", "Set frame-ancestors", "Evidence changed", "````\nresponse\n```"} {
		if !strings.Contains(text, want) {
			t.Errorf("Missing %q", want)
		}
	}
}

func TestMissingDetailedAnalysisIsExplicit(t *testing.T) {
	text := Markdown(Input{DetailedFindings: []*db.DBFinding{{ID: 1, Name: "Header observation", Severity: "info", Status: db.FindingConfirmed}}})
	if !strings.Contains(text, "has not been saved yet") {
		t.Fatal("Missing analysis was concealed")
	}
}

func TestCheckUsesLatestFactAndCannotForgeTable(t *testing.T) {
	description := `ARTEX_TEST_PLAN_V1: {"version":1,"name":"x","target":"https://example.com/","groups":[{"id":"tls","name":"TLS|<script>"}]}`
	one := &db.Node{ID: 1, Payload: json.RawMessage(`{"summary":"[check:tls status:checked] old"}`)}
	two := &db.Node{ID: 2, Payload: json.RawMessage(`{"summary":"[check:tls status:blocked] new"}`)}
	text := renderWebsitePlan(description, []*db.Node{two, one})
	if !strings.Contains(text, "blocked | Fact #2") || strings.Contains(text, "<script>") || strings.Contains(text, "TLS|<") {
		t.Fatal(text)
	}
}
