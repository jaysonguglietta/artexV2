package isolation

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestWebsiteRequestCannotLeaveApprovedOriginOrPath(t *testing.T) {
	policy := WebsitePolicy{Target: "https://example.com:5001/app/", Accounts: []WebsiteAccount{{ID: "reader"}}}
	for _, raw := range []string{`{"path":"https://evil.invalid/"}`, `{"path":"//evil.invalid/"}`, `{"path":"/admin"}`, `{"path":"/app/../secret"}`, `{"path":"/app/%2e%2e/secret"}`, `{"path":"/app/%252e%252e/secret"}`, `{"path":"/app/","method":"POST"}`, `{"path":"/app/","headers":{"Authorization":"leak"}}`, `{"path":"/app/","account_id":"other-task"}`, `{"path":"/app/","insecure":true}`} {
		if ValidateWebsiteRequest(json.RawMessage(raw), policy) == nil {
			t.Fatal("accepted", raw)
		}
	}
	if err := ValidateWebsiteRequest(json.RawMessage(`{"path":"/app/test?q=marker","account_id":"reader"}`), policy); err != nil {
		t.Fatal(err)
	}
}
func TestManagedHTTPIsSingleAttemptRedactsAuthAndDoesNotFollowRedirects(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "Bearer fixture-only-token" {
			t.Error("approved account was not attached")
		}
		w.Header().Set("Set-Cookie", "test=server-session-secret; Secure; HttpOnly; SameSite=Strict")
		w.Header().Set("Location", "https://other.invalid/?token=server-session-secret")
		w.WriteHeader(302)
		_, _ = w.Write([]byte("echo fixture-only-token"))
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	ip, _, _ := net.SplitHostPort(u.Host)
	policy := WebsitePolicy{Target: server.URL + "/", IPs: []string{ip}, Approved: true, MaxRequests: 3, Used: 1, Accounts: []WebsiteAccount{{ID: "reader", Kind: "bearer", Secret: "fixture-only-token"}}}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	result, err := runWebsiteRequestWithRoots(context.Background(), json.RawMessage(`{"path":"/","account_id":"reader"}`), policy, roots)
	if err != nil || result.IsError {
		t.Fatal(result, err)
	}
	text := result.Flatten()
	if hits.Load() != 1 || strings.Contains(text, "fixture-only-token") || strings.Contains(text, "server-session-secret") {
		t.Fatal("request/credential boundary failed", text)
	}
	if !strings.Contains(text, `"status":302`) || !strings.Contains(text, "HttpOnly") {
		t.Fatal(text)
	}
}
func TestManagedHTTPRejectsUntrustedTLSWithoutSendingHTTP(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	ip, _, _ := net.SplitHostPort(u.Host)
	result, err := runWebsiteRequest(context.Background(), json.RawMessage(`{"path":"/"}`), WebsitePolicy{Target: server.URL + "/", IPs: []string{ip}, Approved: true})
	if err != nil || hits.Load() != 0 || !strings.Contains(result.Flatten(), "certificate") {
		t.Fatal("TLS verification bypassed", result, err)
	}
}
func TestWebsiteSecretRedactionPreservesJSON(t *testing.T) {
	value := map[string]any{"body": "credential a\"b and opaque-token", "status": 200}
	redacted := scrubWebsiteTree(value, []string{"a\"b", "opaque-token"})
	raw, err := json.Marshal(redacted)
	if err != nil || !json.Valid(raw) || strings.Contains(string(raw), "opaque-token") {
		t.Fatal(string(raw), err)
	}
}

func TestCredentialStatusRequiresKnownSameOriginRedirect(t *testing.T) {
	target, _ := url.Parse("https://example.invalid:5001/app")
	account := WebsiteAccount{Kind: "cookie", SignInPath: "/login"}
	for _, tc := range []struct {
		code           int
		location, want string
	}{
		{401, "/login", "rejected"},
		{302, "/login?next=/app", "sign_in_again"},
		{307, "https://example.invalid:5001/login", "sign_in_again"},
		{302, "https://other.invalid/login", ""},
		{302, "https://example.invalid/login", ""},
		{302, "/login-help", ""},
		{200, "/login", ""},
	} {
		response := &http.Response{StatusCode: tc.code, Header: http.Header{"Location": {tc.location}}}
		if got := credentialStatus(response, target, account); got != tc.want {
			t.Errorf("%d %s: got %q, want %q", tc.code, tc.location, got, tc.want)
		}
	}
}
