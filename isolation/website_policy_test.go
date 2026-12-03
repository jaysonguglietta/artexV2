package isolation

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func websiteBrokerFixture(t *testing.T) *Broker {
	t.Helper()
	b, err := NewBroker(Policy{Sessions: map[string][]string{}, DNS: []string{"1.1.1.1"}, Management: []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}}, "sha256:"+strings.Repeat("a", 64), "test-network", strings.Repeat("s", 32))
	if err != nil {
		t.Fatal(err)
	}
	if err = b.openWebsiteStore(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	return b
}
func approveWebsiteFixture(t *testing.T, b *Broker) {
	t.Helper()
	_, err := b.websiteControl(WebsiteControl{Session: "task-1", Action: "approve", Target: "https://example.com:5001/app/", IPs: []string{"93.184.216.34"}, MaxRequests: 3, IntervalMS: 1000})
	if err != nil {
		t.Fatal(err)
	}
}
func TestWebsiteApprovalRejectsPrivateAndManagementDestinations(t *testing.T) {
	b := websiteBrokerFixture(t)
	for _, ip := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "198.18.0.1", "224.0.0.1"} {
		if _, err := b.websiteControl(WebsiteControl{Session: "task-1", Action: "approve", Target: "https://example.com/", IPs: []string{ip}, MaxRequests: 100, IntervalMS: 1000}); err == nil {
			t.Fatal("accepted", ip)
		}
	}
	b.Policy.Management = append(b.Policy.Management, "93.184.216.0/24")
	if _, err := b.websiteControl(WebsiteControl{Session: "task-1", Action: "approve", Target: "https://example.com/", IPs: []string{"93.184.216.34"}, MaxRequests: 100, IntervalMS: 1000}); err == nil {
		t.Fatal("management deny bypassed")
	}
}
func TestWebsiteBudgetPersistsAndCannotBeResetByReapproval(t *testing.T) {
	b := websiteBrokerFixture(t)
	approveWebsiteFixture(t, b)
	first, err := b.reserveWebsite(context.Background(), "task-1")
	if err != nil || first.Used != 1 {
		t.Fatal(first, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if _, err = b.reserveWebsite(ctx, "task-1"); err == nil {
		t.Fatal("minimum interval was bypassed")
	}
	snapshot, err := b.websiteControl(WebsiteControl{Session: "task-1", Action: "approve", Target: "https://example.com:5001/app/", IPs: []string{"93.184.216.34"}, MaxRequests: 1, IntervalMS: 1000})
	if err != nil || snapshot.Used != 1 {
		t.Fatal(snapshot, err)
	}
	if _, err = b.reserveWebsite(context.Background(), "task-1"); err == nil {
		t.Fatal("exhausted budget was reset")
	}
	other := websiteBrokerFixture(t)
	other.Token = b.Token
	if err = other.openWebsiteStore(filepath.Dir(b.web.path)); err != nil {
		t.Fatal(err)
	}
	policy, ok := other.websitePolicy("task-1")
	if !ok || policy.Used != 1 {
		t.Fatal("restart reset usage", policy)
	}
	if _, err = other.reserveWebsite(context.Background(), "task-1"); err == nil {
		t.Fatal("restart bypassed exhausted budget")
	}
}
func TestWebsiteAccountsEncryptedAndNeverReadBack(t *testing.T) {
	b := websiteBrokerFixture(t)
	approveWebsiteFixture(t, b)
	status, err := b.websiteControl(WebsiteControl{Session: "task-1", Action: "account_add", Account: &WebsiteAccount{Name: "Reader", Kind: "basic", Username: "fixture-user", Secret: "fixture-only-password"}})
	if err != nil || len(status.Accounts) != 1 {
		t.Fatal(status, err)
	}
	raw, _ := json.Marshal(status)
	if strings.Contains(string(raw), "fixture-user") || strings.Contains(string(raw), "fixture-only-password") {
		t.Fatal("credential readback", string(raw))
	}
	ciphertext, err := os.ReadFile(b.web.path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(ciphertext), "fixture-only-password") || strings.Contains(string(ciphertext), "example.com") {
		t.Fatal("plaintext broker storage")
	}
	if mode, _ := os.Stat(b.web.path); mode.Mode().Perm() != 0600 {
		t.Fatal("policy file is not private")
	}
	if _, err = b.websiteControl(WebsiteControl{Session: "task-1", Action: "approve", Target: "https://other.example/", IPs: []string{"93.184.216.34"}, MaxRequests: 3, IntervalMS: 1000}); err == nil {
		t.Fatal("credential origin rebound")
	}
	id := status.Accounts[0].ID
	status, err = b.websiteControl(WebsiteControl{Session: "task-1", Action: "account_delete", AccountID: id})
	if err != nil || len(status.Accounts) != 0 {
		t.Fatal(status, err)
	}
}
func TestManagedBrokerRejectsAlternateExecutionToolsBeforeDocker(t *testing.T) {
	b := websiteBrokerFixture(t)
	approveWebsiteFixture(t, b)
	for _, tool := range []string{"Bash", "WebFetch", "Custom", "__mcp_raw", "shell_open"} {
		body, _ := json.Marshal(Request{Session: "task-1", RunID: NewRunID(), Tool: tool, Input: json.RawMessage(`{}`)})
		r := httptest.NewRequest(http.MethodPost, "/v1/call", strings.NewReader(string(body)))
		r.Header.Set("Authorization", "Bearer "+b.Token)
		w := httptest.NewRecorder()
		b.ServeHTTP(w, r)
		if w.Code != 403 || !strings.Contains(w.Body.String(), "only WebsiteRequest") {
			t.Fatal(tool, w.Code, w.Body.String())
		}
	}
	policy, _ := b.websitePolicy("task-1")
	if policy.Used != 0 {
		t.Fatal("rejected tools consumed network budget")
	}
}
func TestManagedRevocationDoesNotFallBackToLegacyPolicy(t *testing.T) {
	b := websiteBrokerFixture(t)
	approveWebsiteFixture(t, b)
	b.Policy.Sessions["task-1"] = []string{"93.184.216.34/32"}
	if _, err := b.websiteControl(WebsiteControl{Session: "task-1", Action: "revoke"}); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(Request{Session: "task-1", RunID: NewRunID(), Tool: "Bash", Input: json.RawMessage(`{}`)})
	r := httptest.NewRequest(http.MethodPost, "/v1/call", strings.NewReader(string(body)))
	r.Header.Set("Authorization", "Bearer "+b.Token)
	w := httptest.NewRecorder()
	b.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("revocation bypass", w.Code)
	}
}

func TestWebsiteConcurrentReservationsShareSpacingAndBudget(t *testing.T) {
	b := websiteBrokerFixture(t)
	approveWebsiteFixture(t, b)
	start := time.Now()
	done := make(chan error, 4)
	for i := 0; i < 4; i++ {
		go func() { _, err := b.reserveWebsite(context.Background(), "task-1"); done <- err }()
	}
	successes := 0
	for i := 0; i < 4; i++ {
		if <-done == nil {
			successes++
		}
	}
	if successes != 3 || time.Since(start) < 2*time.Second {
		t.Fatalf("shared enforcement failed: successes=%d duration=%s", successes, time.Since(start))
	}
}

func TestWebsiteControlCannotRaceForegroundRequest(t *testing.T) {
	b := websiteBrokerFixture(t)
	approveWebsiteFixture(t, b)
	b.gate <- struct{}{}
	_, err := b.websiteControl(WebsiteControl{Session: "task-1", Action: "revoke"})
	<-b.gate
	if err == nil {
		t.Fatal("control changed during foreground dispatch")
	}
}

func TestWebsiteReservationFailsClosedWithoutDurableStore(t *testing.T) {
	b := websiteBrokerFixture(t)
	approveWebsiteFixture(t, b)
	b.web.path = filepath.Join(t.TempDir(), "missing", "store")
	if _, err := b.reserveWebsite(context.Background(), "task-1"); err == nil {
		t.Fatal("reservation succeeded without durable persistence")
	}
	p, _ := b.websitePolicy("task-1")
	if p.Used != 0 {
		t.Fatal("failed reservation changed memory")
	}
}

func TestWebsiteURLRejectsAmbiguousApprovalPaths(t *testing.T) {
	for _, u := range []string{"https://example.com/app/../", "https://example.com/app/%2e%2e/", "https://example.com/app//x", "https://example.com/app%2fx"} {
		if _, err := WebsiteURL(u); err == nil {
			t.Fatal("accepted", u)
		}
	}
}

func TestManagedRuntimeRejectsRawExecutionAndUntrustedConfig(t *testing.T) {
	t.Setenv("WORKER_WEB_ONLY", "1")
	runtime := &Runtime{}
	for _, tool := range []string{"Bash", "WebFetch", "WebsiteRequest"} {
		body, _ := json.Marshal(Request{Tool: tool, Input: json.RawMessage(`{}`)})
		w := httptest.NewRecorder()
		runtime.ServeHTTP(w, httptest.NewRequest("POST", "/", strings.NewReader(string(body))))
		var out Response
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Error == "" {
			t.Fatal(tool, w.Body.String(), err)
		}
	}
}

func TestWebsiteThrottleRefreshAndPurgeSurviveRestart(t *testing.T) {
	b := websiteBrokerFixture(t)
	approveWebsiteFixture(t, b)
	control := func(action, id string, account *WebsiteAccount) *WebsiteStatus {
		t.Helper()
		status, err := b.websiteControl(WebsiteControl{Session: "task-1", Action: action, AccountID: id, Account: account})
		if err != nil {
			t.Fatal(err)
		}
		return status
	}
	status := control("account_add", "", &WebsiteAccount{Name: "Reader", Kind: "cookie", Secret: "session=initial"})
	id := status.Accounts[0].ID
	if _, err := b.reserveWebsite(t.Context(), "task-1"); err != nil {
		t.Fatal(err)
	}
	if err := b.stopWebsite("task-1", 429); err != nil {
		t.Fatal(err)
	}
	control("account_refresh", id, &WebsiteAccount{Secret: "session=replacement"})
	dir := filepath.Dir(b.web.path)
	if err := b.openWebsiteStore(dir); err != nil {
		t.Fatal(err)
	}
	policy, _ := b.websitePolicy("task-1")
	if policy.Accounts[0].ID != id || policy.Accounts[0].Secret != "session=replacement" || policy.StopStatus != 429 {
		t.Fatal("refresh or stop was not persisted")
	}
	if _, err := b.reserveWebsite(t.Context(), "task-1"); err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatal("throttle stop did not block dispatch", err)
	}
	if status := control("clear_stop", "", nil); status.Used != 1 || status.StopStatus != 0 {
		t.Fatal("clearing the stop changed the budget or did not clear the stop")
	}
	control("purge_credentials", "", nil)
	if err := b.openWebsiteStore(dir); err != nil {
		t.Fatal(err)
	}
	policy, _ = b.websitePolicy("task-1")
	if policy.Approved || len(policy.Accounts) != 0 {
		t.Fatal("deleted task retained active access or credentials")
	}
}

func TestPublicHTTPSPolicyCapsAttemptsAndRejectsSavedAccount(t *testing.T) {
	b := websiteBrokerFixture(t)
	approveWebsiteFixture(t, b)
	status, err := b.websiteControl(WebsiteControl{Session: "task-1", Action: "account_add", Account: &WebsiteAccount{
		Name: "Fixture account", Kind: "bearer", Secret: "synthetic-only",
	}})
	if err != nil {
		t.Fatal(err)
	}
	id := status.Accounts[0].ID
	approval := WebsiteControl{Session: "task-1", Action: "approve", Target: status.Target, IPs: status.IPs, MaxRequests: 12, IntervalMS: 1000, PublicHTTPS: true}
	status, err = b.websiteControl(approval)
	if err != nil || !status.PublicHTTPS || len(status.Accounts) != 0 {
		t.Fatal("public approval did not hide saved accounts", err)
	}
	approval.PublicHTTPS = false
	approval.MaxRequests = 13
	if _, err := b.websiteControl(approval); err == nil {
		t.Fatal("reapproval raised the public cap")
	}
	policy, _ := b.websitePolicy("task-1")
	if len(policy.Accounts) != 1 {
		t.Fatal("fixture must retain a saved account")
	}
	if err := ValidateWebsiteRequest(json.RawMessage(`{"account_id":"`+id+`"}`), policy); err == nil {
		t.Fatal("public policy accepted a saved account")
	}
	if err := ValidateWebsiteRequest(json.RawMessage(`{}`), policy); err != nil {
		t.Fatal(err)
	}
	// Seed usage immediately before the boundary to avoid real pacing delays.
	policy.Used = 11
	policy.NextAt = 0
	b.web.policies["task-1"] = policy
	if reserved, err := b.reserveWebsite(t.Context(), "task-1"); err != nil || reserved.Used != 12 || len(reserved.Accounts) != 0 {
		t.Fatal("twelfth attempt was not reserved", err)
	}
	if err := b.openWebsiteStore(filepath.Dir(b.web.path)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.reserveWebsite(t.Context(), "task-1"); err == nil || !strings.Contains(err.Error(), "budget exhausted") {
		t.Fatal("thirteenth attempt was not blocked after reload", err)
	}
}
