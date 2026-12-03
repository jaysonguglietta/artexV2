package isolation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

type WebsiteRequestInput struct {
	Path      string            `json:"path"`
	Method    string            `json:"method,omitempty"`
	AccountID string            `json:"account_id,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	TLSOnly   bool              `json:"tls_only,omitempty"`
}

func parseWebsiteRequest(raw json.RawMessage, policy WebsitePolicy) (WebsiteRequestInput, *url.URL, error) {
	var input WebsiteRequestInput
	if len(raw) > 8192 {
		return input, nil, errors.New("website request is too large")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil {
		return input, nil, errors.New("invalid WebsiteRequest arguments")
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return input, nil, errors.New("trailing website request data")
	}
	target, err := WebsiteURL(policy.Target)
	if err != nil {
		return input, nil, err
	}
	if input.Path == "" {
		input.Path = target.EscapedPath()
	}
	if !strings.HasPrefix(input.Path, "/") || strings.HasPrefix(input.Path, "//") || strings.ContainsAny(input.Path, "\\\r\n\x00") {
		return input, nil, errors.New("use a relative path on the approved website")
	}
	relative, err := url.Parse(input.Path)
	if err != nil || relative.Host != "" || relative.Scheme != "" || relative.Fragment != "" {
		return input, nil, errors.New("absolute URLs and fragments are prohibited")
	}
	lower := strings.ToLower(relative.EscapedPath())
	for _, encoded := range []string{"%2f", "%5c", "%2e", "%25"} {
		if strings.Contains(lower, encoded) {
			return input, nil, errors.New("encoded path separators and ambiguous traversal are prohibited")
		}
	}
	clean := path.Clean(relative.Path)
	if strings.Contains(relative.Path, "//") || clean != strings.TrimSuffix(relative.Path, "/") && relative.Path != "/" {
		return input, nil, errors.New("ambiguous website path")
	}
	prefix := strings.TrimSuffix(target.Path, "/")
	if prefix != "" && relative.Path != prefix && !strings.HasPrefix(relative.Path, prefix+"/") {
		return input, nil, errors.New("path is outside the approved subtree")
	}
	if input.Method == "" {
		input.Method = "GET"
	}
	if input.Method != "GET" && input.Method != "HEAD" && input.Method != "OPTIONS" {
		return input, nil, errors.New("managed tests permit GET, HEAD and OPTIONS only")
	}
	if len(input.Headers) > 6 {
		return input, nil, errors.New("too many custom headers")
	}
	allowed := map[string]bool{"accept": true, "origin": true, "access-control-request-method": true, "access-control-request-headers": true}
	for name, value := range input.Headers {
		if !allowed[strings.ToLower(name)] || len(value) > 512 || strings.ContainsAny(value, "\r\n\x00") {
			return input, nil, errors.New("unsupported or unsafe request header")
		}
	}
	if input.AccountID != "" {
		if policy.PublicHTTPS {
			return input, nil, errors.New("Public HTTPS requests must be anonymous")
		}
		found := false
		for _, account := range policy.Accounts {
			if account.ID == input.AccountID {
				found = true
			}
		}
		if !found {
			return input, nil, errors.New("test account is not approved for this assessment")
		}
	}
	result := *target
	result.Path = relative.Path
	result.RawPath = relative.RawPath
	result.RawQuery = relative.RawQuery
	return input, &result, nil
}
func ValidateWebsiteRequest(raw json.RawMessage, policy WebsitePolicy) error {
	_, _, err := parseWebsiteRequest(raw, policy)
	return err
}

func websiteSecrets(accounts []WebsiteAccount) []string {
	values := []string{}
	for _, account := range accounts {
		values = append(values, account.Secret)
		if account.Kind == "basic" {
			values = append(values, account.Username, base64.StdEncoding.EncodeToString([]byte(account.Username+":"+account.Secret)))
		}
		if account.Kind == "cookie" {
			r, _ := http.NewRequest("GET", "https://example.invalid", nil)
			r.Header.Set("Cookie", account.Secret)
			for _, cookie := range r.Cookies() {
				values = append(values, cookie.Value)
			}
		}
	}
	out := []string{}
	for _, value := range values {
		if value != "" {
			out = append(out, value, url.QueryEscape(value))
			encoded, _ := json.Marshal(value)
			if len(encoded) > 2 {
				out = append(out, string(encoded[1:len(encoded)-1]))
			}
		}
	}
	return out
}
func scrubWebsite(value string, secrets []string) string {
	for _, secret := range secrets {
		value = strings.ReplaceAll(value, secret, "<redacted>")
	}
	return value
}
func redactedLocation(value string) string {
	u, err := url.Parse(value)
	if err != nil {
		return "<invalid location>"
	}
	q := u.Query()
	for key := range q {
		q.Set(key, "<redacted>")
	}
	u.RawQuery = q.Encode()
	u.User = nil
	return u.String()
}

// Exactly one application request (or one TLS-only handshake), no retries,
// redirects, system proxy, environment credentials or implicit subresources.
func runWebsiteRequest(ctx context.Context, raw json.RawMessage, policy WebsitePolicy) (actool.Result, error) {
	return runWebsiteRequestWithRoots(ctx, raw, policy, nil)
}

// Root injection is internal and used only by local TLS fixture tests. Production
// always supplies nil and retains the system trust store.
func runWebsiteRequestWithRoots(ctx context.Context, raw json.RawMessage, policy WebsitePolicy, roots *x509.CertPool, metadata ...*Response) (actool.Result, error) {
	input, target, err := parseWebsiteRequest(raw, policy)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if policy.PublicHTTPS {
		policy.Accounts = nil
	}
	secrets := websiteSecrets(policy.Accounts)
	output := func(value any) (actool.Result, error) {
		encoded, e := json.Marshal(value)
		if e != nil {
			return actool.Errorf("website response encoding failed"), nil
		}
		var tree any
		if json.Unmarshal(encoded, &tree) != nil {
			return actool.Errorf("website response decoding failed"), nil
		}
		encoded, e = json.Marshal(scrubWebsiteTree(tree, secrets))
		if e != nil {
			return actool.Errorf("website response encoding failed"), nil
		}
		return actool.Text(string(encoded)), nil
	}
	if len(policy.IPs) == 0 {
		return actool.Errorf("approved IP pin is missing"), nil
	}
	port := target.Port()
	if port == "" {
		port = "443"
	}
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", net.JoinHostPort(policy.IPs[0], port))
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	tlsConfig := &tls.Config{ServerName: target.Hostname(), MinVersion: tls.VersionTLS12, RootCAs: roots}
	if input.TLSOnly {
		started := time.Now().UTC()
		conn, e := dial(ctx, "tcp", target.Host)
		if e != nil {
			return output(map[string]any{"url": target.String(), "utc": started, "error": "connection failed: " + e.Error(), "request_number": policy.Used})
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		tlsConn := tls.Client(conn, tlsConfig)
		e = tlsConn.HandshakeContext(ctx)
		state := tlsConn.ConnectionState()
		certificates := state.PeerCertificates
		var verification *tls.CertificateVerificationError
		if errors.As(e, &verification) {
			certificates = verification.UnverifiedCertificates
		}
		chain := []map[string]any{}
		for index, certificate := range certificates {
			digest := sha256.Sum256(certificate.Raw)
			chain = append(chain, map[string]any{"presented_index": index, "sha256": hex.EncodeToString(digest[:]), "subject": certificate.Subject.String(), "issuer": certificate.Issuer.String(), "dns_names": certificate.DNSNames, "not_before": certificate.NotBefore.UTC(), "not_after": certificate.NotAfter.UTC(), "pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw}))})
		}
		result := map[string]any{"url": target.String(), "utc": started, "request_number": policy.Used, "chain": chain, "tls_version": state.Version, "cipher_suite": state.CipherSuite, "validated": e == nil}
		if e != nil {
			result["error"] = e.Error()
			result["attribution_note"] = "Inspect the verifier and certificate dates; a chain error is not proof that the leaf expired."
		}
		return output(result)
	}
	transport := &http.Transport{Proxy: nil, DialContext: dial, TLSClientConfig: tlsConfig, DisableKeepAlives: true, DisableCompression: true, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 12 * time.Second, MaxResponseHeaderBytes: 64 << 10}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, input.Method, target.String(), nil)
	if err != nil {
		return actool.Errorf("invalid website request"), nil
	}
	req.Header.Set("User-Agent", "ARTEX managed website assessment")
	req.Header.Set("Accept-Encoding", "identity")
	for name, value := range input.Headers {
		req.Header.Set(name, value)
	}
	for _, account := range policy.Accounts {
		if account.ID == input.AccountID {
			switch account.Kind {
			case "basic":
				req.SetBasicAuth(account.Username, account.Secret)
			case "bearer":
				req.Header.Set("Authorization", "Bearer "+account.Secret)
			case "cookie":
				req.Header.Set("Cookie", account.Secret)
			}
		}
	}
	started := time.Now().UTC()
	response, err := client.Do(req)
	if err != nil {
		return output(map[string]any{"url": target.String(), "method": input.Method, "utc": started, "error": err.Error(), "request_number": policy.Used, "network_attempted": true})
	}
	defer response.Body.Close()
	if len(metadata) > 0 {
		result := metadata[0]
		if response.StatusCode == 429 || response.StatusCode == 503 {
			result.WebsiteStopStatus = response.StatusCode
		}
		for _, account := range policy.Accounts {
			if account.ID != input.AccountID {
				continue
			}
			result.WebsiteAccountID = account.ID
			result.WebsiteCredentialStatus = credentialStatus(response, target, account)
			break
		}
	}
	headers := map[string][]string{}
	for name, values := range response.Header {
		lower := strings.ToLower(name)
		if lower == "authorization" || lower == "proxy-authorization" || lower == "x-api-key" {
			headers[name] = []string{"<redacted>"}
			continue
		}
		copyValues := []string{}
		for _, value := range values {
			if lower == "set-cookie" {
				parts := strings.SplitN(value, ";", 2)
				cookie := strings.SplitN(parts[0], "=", 2)
				value = cookie[0] + "=<redacted>"
				if len(parts) == 2 {
					value += ";" + parts[1]
				}
			}
			if lower == "location" {
				value = redactedLocation(value)
			}
			copyValues = append(copyValues, value)
		}
		headers[name] = copyValues
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, (128<<10)+1))
	if err != nil {
		return output(map[string]any{"url": target.String(), "status": response.StatusCode, "error": "response body could not be read", "request_number": policy.Used})
	}
	truncated := len(body) > 128<<10
	if truncated {
		body = body[:128<<10]
	}
	return output(map[string]any{"url": redactedLocation(target.String()), "method": input.Method, "utc": started, "status": response.StatusCode, "headers": headers, "body": string(body), "body_truncated": truncated, "account_id": input.AccountID, "request_number": policy.Used, "request_limit": policy.MaxRequests, "interval_ms": policy.IntervalMS})
}

func scrubWebsiteTree(value any, secrets []string) any {
	switch item := value.(type) {
	case string:
		return scrubWebsite(item, secrets)
	case map[string]any:
		for key, child := range item {
			item[key] = scrubWebsiteTree(child, secrets)
		}
		return item
	case []any:
		for index, child := range item {
			item[index] = scrubWebsiteTree(child, secrets)
		}
		return item
	default:
		return value
	}
}

func credentialStatus(response *http.Response, target *url.URL, account WebsiteAccount) string {
	if response.StatusCode == http.StatusUnauthorized {
		return "rejected"
	}
	switch response.StatusCode {
	case 301, 302, 303, 307, 308:
	default:
		return ""
	}
	location := response.Header.Get("Location")
	if account.Kind != "cookie" || account.SignInPath == "" || location == "" {
		return ""
	}
	u, err := target.Parse(location)
	if err == nil && u.User == nil && u.Scheme == target.Scheme &&
		strings.EqualFold(u.Host, target.Host) && u.EscapedPath() == account.SignInPath {
		return "sign_in_again"
	}
	return ""
}
