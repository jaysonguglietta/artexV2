package report

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

type websitePlan struct {
	Version int    `json:"version"`
	Name    string `json:"name"`
	Target  string `json:"target"`
	Groups  []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"groups"`
}

var checkOutcome = regexp.MustCompile(`^\[check:([a-z][a-z0-9_-]{0,31}) status:(checked|issue|recommendation|blocked|not_tested)\]`)

func plain(value string) string {
	value = strings.ReplaceAll(strings.ReplaceAll(value, "\r", " "), "\n", " ")
	replacer := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\\", "\\\\", "`", "\\`", "*", "\\*", "_", "\\_", "[", "\\[", "]", "\\]", "#", "\\#", "|", "\\|")
	return replacer.Replace(value)
}

func literalBlock(value string) string {
	// User-controlled evidence must not close its containing code fence.
	longest := 3
	for _, run := range regexp.MustCompile("`+").FindAllString(value, -1) {
		if len(run) >= longest {
			longest = len(run) + 1
		}
	}
	fence := strings.Repeat("`", longest)
	return fence + "\n" + value + "\n" + fence + "\n\n"
}

func renderWebsitePlan(description string, facts []*db.Node) string {
	var plan websitePlan
	found := false
	for _, line := range strings.Split(description, "\n") {
		if strings.HasPrefix(line, "ARTEX_TEST_PLAN_V1: ") && len(line) < 16384 {
			if json.Unmarshal([]byte(strings.TrimPrefix(line, "ARTEX_TEST_PLAN_V1: ")), &plan) == nil && plan.Version == 1 && len(plan.Groups) > 0 && len(plan.Groups) <= 16 {
				found = true
			}
			break
		}
	}
	if !found {
		return ""
	}
	type outcome struct {
		id     int64
		status string
	}
	outcomes := map[string]outcome{}
	for _, fact := range facts {
		var payload struct {
			Summary string `json:"summary"`
		}
		if fact == nil || json.Unmarshal(fact.Payload, &payload) != nil {
			continue
		}
		match := checkOutcome.FindStringSubmatch(payload.Summary)
		if len(match) == 3 && fact.ID > outcomes[match[1]].id {
			outcomes[match[1]] = outcome{fact.ID, match[2]}
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "## Selected website tests\n\n- **Test pack:** %s\n- **Target:** %s\n\n", plain(plan.Name), plain(plan.Target))
	b.WriteString("Statuses below are agent-recorded outcomes, not an independent verification of coverage. A missing outcome means the check has not been documented.\n\n| Test group | Recorded outcome | Evidence record |\n| --- | --- | --- |\n")
	for _, group := range plan.Groups {
		result := outcomes[group.ID]
		if result.id == 0 {
			fmt.Fprintf(&b, "| %s | Not recorded / unverified | — |\n", plain(group.Name))
		} else {
			fmt.Fprintf(&b, "| %s | %s | Fact #%d |\n", plain(group.Name), plain(strings.ReplaceAll(result.status, "_", " ")), result.id)
		}
	}
	b.WriteString("\n")
	return b.String()
}
