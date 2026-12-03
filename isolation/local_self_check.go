package isolation

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"time"
)

type LocalCheckResult struct {
	Skipped bool   `json:"skipped,omitempty"`
	Name    string `json:"name"`
	Passed  bool   `json:"passed"`
	Detail  string `json:"detail"`
}

// LocalSelfCheck exercises broker logic in process. It never uses the configured
// broker, starts a container, resolves DNS, or opens a network connection.
func LocalSelfCheck(ctx context.Context) ([]LocalCheckResult, error) {
	dir, err := os.MkdirTemp("", "artex-self-check-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	b, err := NewBroker(Policy{DNS: []string{"192.0.2.53"}, Management: []string{"10.0.0.0/8"}}, "sha256:"+strings.Repeat("0", 64), "offline-fixture", NewRunID()+NewRunID())
	if err != nil {
		return nil, err
	}
	b.dockerFn = func(context.Context, []byte, ...string) ([]byte, error) {
		return nil, errors.New("container execution disabled in self-check")
	}
	if err := b.openWebsiteStore(dir); err != nil {
		return nil, err
	}
	const scope = "task-1"
	control := WebsiteControl{Session: scope, Action: "approve", Target: "https://fixture.invalid:5001/public/", IPs: []string{"93.184.216.34"}, MaxRequests: 2, IntervalMS: 1000}
	if _, err := b.websiteControl(control); err != nil {
		return nil, err
	}
	results := make([]LocalCheckResult, 0, 8)
	add := func(name string, passed bool, success, failure string) {
		detail := failure
		if passed {
			detail = success
		}
		results = append(results, LocalCheckResult{Name: name, Passed: passed, Detail: detail})
	}
	policy, _ := b.websitePolicy(scope)
	allowed := ValidateWebsiteRequest(json.RawMessage(`{"path":"/public/page"}`), policy) == nil
	blocked := ValidateWebsiteRequest(json.RawMessage(`{"path":"/outside"}`), policy) != nil &&
		ValidateWebsiteRequest(json.RawMessage(`{"path":"https://outside.invalid/"}`), policy) != nil &&
		ValidateWebsiteRequest(json.RawMessage(`{"path":"/public/page","method":"POST"}`), policy) != nil
	add("Target restrictions", allowed && blocked, "Allowed the fixture path and rejected requests outside scope or using POST.", "Review the managed request path and method enforcement.")
	body, _ := json.Marshal(Request{Session: scope, RunID: NewRunID(), Tool: "Bash", Input: json.RawMessage(`{}`)})
	r := httptest.NewRequest(http.MethodPost, "/v1/call", strings.NewReader(string(body)))
	r.Header.Set("Authorization", "Bearer "+b.Token)
	w := httptest.NewRecorder()
	b.ServeHTTP(w, r)
	add("Tool restrictions", w.Code == http.StatusForbidden && strings.Contains(w.Body.String(), "only WebsiteRequest"), "The broker rejected the raw tool before dispatch.", "Review the broker’s managed tool restrictions.")
	first, firstErr := b.reserveWebsite(ctx, scope)
	short, cancel := context.WithTimeout(ctx, 25*time.Millisecond)
	_, spacingErr := b.reserveWebsite(short, scope)
	cancel()
	second, secondErr := b.reserveWebsite(ctx, scope)
	add("Request spacing", firstErr == nil && secondErr == nil && errors.Is(spacingErr, context.DeadlineExceeded), "A second attempt had to wait for the configured interval.", "Review broker request spacing.")
	reopenErr := b.openWebsiteStore(dir)
	_, budgetErr := b.reserveWebsite(ctx, scope)
	add("Persistent request budget", reopenErr == nil && first != nil && first.Used == 1 && second != nil && second.Used == 2 && budgetErr != nil && strings.Contains(budgetErr.Error(), "budget exhausted"), "The exhausted budget remained exhausted after reopening fixture state.", "Review broker budget accounting and state storage.")
	stopErr := b.stopWebsite(scope, http.StatusTooManyRequests)
	reopenErr = b.openWebsiteStore(dir)
	_, stoppedErr := b.reserveWebsite(ctx, scope)
	add("Throttling stop", stopErr == nil && reopenErr == nil && stoppedErr != nil && strings.Contains(stoppedErr.Error(), "stopped after HTTP 429"), "A simulated 429 stop persisted and blocked further requests.", "Review the broker’s persisted stop state.")
	target, _ := url.Parse(control.Target)
	account := WebsiteAccount{Kind: "cookie", SignInPath: "/login"}
	rejected := credentialStatus(&http.Response{StatusCode: 401}, target, account)
	login := credentialStatus(&http.Response{StatusCode: 302, Header: http.Header{"Location": {"/login"}}}, target, account)
	external := credentialStatus(&http.Response{StatusCode: 302, Header: http.Header{"Location": {"https://other.invalid/login"}}}, target, account)
	add("Credential notices", rejected == "rejected" && login == "sign_in_again" && external == "", "Synthetic responses produced the expected notices without credentials.", "Review the credential response classifier.")
	public := control
	public.Session = "task-2"
	const cap = 12 // Check the product contract independently of the implementation constant.
	fixture, err := b.websiteControl(public)
	var accountID string
	if err == nil && fixture != nil {
		saved, saveErr := b.websiteControl(WebsiteControl{Session: public.Session, Action: "account_add", Account: &WebsiteAccount{
			Name: "Synthetic account", Kind: "bearer", Secret: "offline-fixture-only",
		}})
		if saveErr == nil && saved != nil && len(saved.Accounts) == 1 {
			accountID = saved.Accounts[0].ID
		}
	}
	public.PublicHTTPS = true
	public.MaxRequests = cap
	approved, approvalErr := b.websiteControl(public)
	public.MaxRequests = cap + 1
	public.PublicHTTPS = false
	_, raiseErr := b.websiteControl(public)
	stored, exists := b.websitePolicy(public.Session)
	if exists {
		// Place only the disposable fixture immediately before the boundary.
		stored.Used = cap - 1
		stored.NextAt = 0
		b.web.policies[public.Session] = stored
	}

	attempt, _ := json.Marshal(WebsiteRequestInput{AccountID: accountID})
	envelope, _ := json.Marshal(Request{Session: public.Session, RunID: NewRunID(), Tool: "WebsiteRequest", Input: attempt})
	request := httptest.NewRequest(http.MethodPost, "/v1/call", strings.NewReader(string(envelope)))
	request.Header.Set("Authorization", "Bearer "+b.Token)
	response := httptest.NewRecorder()
	b.ServeHTTP(response, request)
	after, _ := b.websitePolicy(public.Session)
	last, lastErr := b.reserveWebsite(ctx, public.Session)
	add("Public HTTPS saved-account rejection",
		approvalErr == nil && approved != nil && len(approved.Accounts) == 0 &&
			accountID != "" && len(stored.Accounts) == 1 &&
			response.Code == http.StatusBadRequest && strings.Contains(response.Body.String(), "must be anonymous") &&
			after.Used == cap-1 && last != nil && len(last.Accounts) == 0,
		"The broker rejected a saved synthetic account without charging an attempt or forwarding credentials.",
		"Review Public HTTPS account rejection and credential filtering.")

	reopenErr = b.openWebsiteStore(dir)
	_, blockedErr := b.reserveWebsite(ctx, public.Session)
	add("Public HTTPS 12-attempt cap",
		approvalErr == nil && approved != nil && approved.PublicHTTPS && approved.MaxRequests == cap &&
			raiseErr != nil && lastErr == nil && last != nil && last.Used == cap &&
			reopenErr == nil && blockedErr != nil && strings.Contains(blockedErr.Error(), "budget exhausted"),
		"Attempt 12 was accepted. Attempt 13 stayed blocked after reopening fixture state.",
		"Review the Public HTTPS approval cap and persisted request budget.")
	return results, nil
}
