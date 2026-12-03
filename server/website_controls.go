package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/isolation"
)

func resolveWebsiteTarget(ctx context.Context, target string) (string, []string, error) {
	u, err := isolation.WebsiteURL(strings.TrimSpace(target))
	if err != nil {
		return "", nil, err
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", u.Hostname())
	if err != nil {
		return "", nil, errors.New("could not resolve the website's IPv4 addresses")
	}
	unique := map[string]bool{}
	for _, address := range addresses {
		address = address.Unmap()
		if !isolation.PublicWebsiteIP(address.String()) {
			return "", nil, errors.New("graphical approval accepts public IPv4 websites only; private and reserved networks need separate operator review")
		}
		unique[address.String()] = true
	}
	if len(unique) == 0 || len(unique) > 8 {
		return "", nil, errors.New("expected one to eight public IPv4 addresses")
	}
	ips := []string{}
	for ip := range unique {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	return u.String(), ips, nil
}
func (s *Server) resolveWebsite(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.m.Task(r.PathValue("id")); !ok {
		writeErr(w, 404, "Assessment not found")
		return
	}
	var input struct {
		Target string `json:"target"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	defer r.Body.Close()
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		writeErr(w, 400, "Enter a valid website address")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	target, ips, err := resolveWebsiteTarget(ctx, input.Target)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"target": target, "ips": ips})
}
func isPublicHTTPSPlan(description string) bool {
	for _, line := range strings.Split(description, "\n") {
		raw, ok := strings.CutPrefix(line, "ARTEX_TEST_PLAN_V1: ")
		if !ok {
			continue
		}
		var plan struct {
			Version int    `json:"version"`
			Preset  string `json:"preset"`
		}
		return json.Unmarshal([]byte(raw), &plan) == nil && plan.Version == 1 && plan.Preset == "baseline"
	}
	return false
}

func (s *Server) websiteControl(w http.ResponseWriter, r *http.Request) {
	s.m.websiteSettingsMu.Lock()
	defer s.m.websiteSettingsMu.Unlock()
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Assessment not found")
		return
	}
	lifecycle := task.lifecycleSnapshot()
	if !lifecycle.Paused && !isTerminalStatus(lifecycle.Status) {
		writeErr(w, 409, "Pause the assessment before changing target access, accounts or limits")
		return
	}
	var input struct {
		Action      string                    `json:"action"`
		Target      string                    `json:"target"`
		IPs         []string                  `json:"ips"`
		MaxRequests int                       `json:"max_requests"`
		IntervalMS  int                       `json:"interval_ms"`
		Authorized  bool                      `json:"authorized"`
		Account     *isolation.WebsiteAccount `json:"account"`
		AccountID   string                    `json:"account_id"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	defer r.Body.Close()
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		writeErr(w, 400, "Invalid website settings")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	switch input.Action {
	case "approve", "revoke", "account_add", "account_refresh", "account_delete", "clear_stop":
	default:
		writeErr(w, 400, "Unsupported website action")
		return
	}
	publicHTTPS := isPublicHTTPSPlan(task.Description)
	if input.Action == "approve" {
		if publicHTTPS && input.MaxRequests > isolation.PublicHTTPSMaxRequests {
			writeErr(w, 400, "Public HTTPS allows at most 12 attempts")
			return
		}
		if !input.Authorized {
			writeErr(w, 400, "Confirm ownership or authorization before approving this target")
			return
		}
		target, ips, err := resolveWebsiteTarget(ctx, input.Target)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		supplied := append([]string(nil), input.IPs...)
		sort.Strings(supplied)
		if strings.Join(ips, ",") != strings.Join(supplied, ",") {
			writeErr(w, 409, "DNS addresses changed or were not reviewed. Resolve and review the target again.")
			return
		}
		input.Target = target
	}
	result, err := isolation.WebsiteControlCall(ctx, isolation.WebsiteControl{PublicHTTPS: publicHTTPS, Session: "task-" + task.ID, Action: input.Action, Target: input.Target, IPs: input.IPs, MaxRequests: input.MaxRequests, IntervalMS: input.IntervalMS, Account: input.Account, AccountID: input.AccountID})
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	// Record only action and task identity. Never log request bodies or credentials.
	_, auditErr := task.Store.AppendActivity(db.Activity{Worker: "system", Kind: "text", Summary: "Operator website control: " + input.Action})
	payload := map[string]any{"website": result}
	if auditErr != nil {
		payload["warning"] = "Settings saved, but the task audit event could not be recorded."
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, payload)
}
