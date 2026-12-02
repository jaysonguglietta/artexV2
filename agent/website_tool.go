package agent

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/artex/isolation"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func managedWebsiteTool(taskID int64) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "WebsiteRequest",
		Description: "The only network tool permitted for graphically approved managed website assessments. Make one GET/HEAD/OPTIONS request or TLS-only handshake to a relative path of the approved origin. The broker enforces pinned target/port/path, one shared request budget and minimum spacing across workers and restarts; no redirects/retries. Raw Bash, WebFetch, browsers, custom tools and MCP are blocked in managed mode. Optional approved account_id attaches credentials internally; never ask for or print secrets. Use tls_only first for certificate checks. Account IDs and remaining budget are returned in the task setup information. Do not substitute another network tool after a refusal.",
		Schema:      obj(map[string]any{"path": str("Relative path starting /; defaults to approved starting path"), "method": map[string]any{"type": "string", "enum": []string{"GET", "HEAD", "OPTIONS"}}, "tls_only": map[string]any{"type": "boolean"}, "account_id": str("Optional operator-approved test account ID; omit for anonymous baseline"), "headers": map[string]any{"type": "object", "description": "Only Accept, Origin, Access-Control-Request-Method and Access-Control-Request-Headers are allowed", "additionalProperties": map[string]any{"type": "string"}}}),
		ReadOnly:    func(json.RawMessage) bool { return true }, Concurrent: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			result, err := isolation.Execute(ctx, taskID, "WebsiteRequest", input, tc, nil, nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return result.Result, nil
		},
	})
}

func managedWebsiteSetupTool(taskID int64) actool.CoreTool {
	return readTool("WebsiteSetup", "Read the approved target, enforced request budget and safe test account IDs/labels for this task. This cannot approve targets, change limits or read credentials.", obj(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
		status, err := isolation.WebsiteControlCall(ctx, isolation.WebsiteControl{Session: fmt.Sprintf("task-%d", taskID), Action: "status"})
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return jsonResult(status)
	})
}
