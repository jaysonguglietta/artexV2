package server

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestAssessmentReportIncludesSavedDetailsAndStaysTaskScoped(t *testing.T) {
	s, f, request := trafficEvidenceServer(t)
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || finding == nil || finding.TaskID == nil {
		t.Fatal("fixture finding missing", err)
	}
	taskID := fmt.Sprint(*finding.TaskID)
	detail := "## Attacker prerequisites\nVictim interaction is required.\n## Remediation\nSet the specific control.\n## Retest\nRepeat the saved safe request."
	if _, err := s.m.pg.SetFindingReportByNodeID(f.NodeID, detail); err != nil {
		t.Fatal(err)
	}
	other, err := s.m.CreateTask("Unrelated assessment", "Keep other results separate", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.DeleteTask(other.ID, DeleteTaskOptions{}) })
	var otherID int64
	if _, err := fmt.Sscan(other.ID, &otherID); err != nil {
		t.Fatal(err)
	}
	if _, err := other.Store.RecordFinding(context.Background(), db.RecordFindingInput{TaskID: otherID, ExplorationID: other.ExpID, Name: "OTHER-TASK-RESULT", Summary: "Do not export", Severity: "high"}); err != nil {
		t.Fatal(err)
	}
	response := request("GET", "/api/report?task="+taskID, "")
	if response.Code != 200 {
		t.Fatal(response.Code, response.Body.String())
	}
	text := response.Body.String()
	for _, want := range []string{"Attacker prerequisites", "Set the specific control", "Repeat the saved safe request", "Recorded findings: **1**", "Confirmed findings: **0**"} {
		if !strings.Contains(text, want) {
			t.Errorf("report omitted %q", want)
		}
	}
	if strings.Contains(text, "OTHER-TASK-RESULT") {
		t.Fatal("report included another task's finding")
	}
}
