package isolation

import (
	"context"
	"encoding/json"
	"net/http"
)

// CheckPolicy is read-only: no container, target connection, lease or ledger entry
// is created. Approval changes use the separate authenticated operator endpoint.
func CheckPolicy(ctx context.Context, session string) (bool, error) {
	approved, _, err := InspectPolicy(ctx, session)
	return approved, err
}

func (b *Broker) serveReadiness(w http.ResponseWriter, r *http.Request) {
	// This control request cannot carry tool arguments or execution state.
	var envelope struct {
		Session string `json:"session"`
	}
	if decodeRequest(w, r, 4096, &envelope) != nil {
		http.Error(w, "invalid readiness request", 400)
		return
	}
	if envelope.Session != "" && !sessionPattern.MatchString(envelope.Session) {
		http.Error(w, "invalid session", 400)
		return
	}
	policy, managed := b.websitePolicy(envelope.Session)
	approved := len(b.Policy.Sessions[envelope.Session]) > 0
	var status *WebsiteStatus
	if managed {
		approved = policy.Approved
		status = websiteStatus(policy)
	}
	_ = json.NewEncoder(w).Encode(Response{PolicyApproved: approved, Website: status, WorkerImageID: b.Image})
}

func InspectPolicy(ctx context.Context, session string) (bool, *WebsiteStatus, error) {
	out, err := brokerCall(ctx, Request{Session: session}, "/v1/readiness", brokerLeaseClient)
	return out.PolicyApproved, out.Website, err
}

// ConfiguredWorkerImage reports the broker's pinned worker image without running a worker.
func ConfiguredWorkerImage(ctx context.Context) (string, error) {
	out, err := brokerCall(ctx, Request{}, "/v1/readiness", brokerLeaseClient)
	return out.WorkerImageID, err
}
