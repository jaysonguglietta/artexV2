package isolation

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// WebsitePolicy is broker-owned configuration. Credentials are encrypted at rest,
// never returned by status, and injected only into the constrained worker call.
const PublicHTTPSMaxRequests = 12

type WebsitePolicy struct {
	PublicHTTPS bool             `json:"public_https,omitempty"`
	StopStatus  int              `json:"stop_status,omitempty"`
	Target      string           `json:"target"`
	IPs         []string         `json:"ips"`
	Approved    bool             `json:"approved"`
	MaxRequests int              `json:"max_requests"`
	IntervalMS  int              `json:"interval_ms"`
	Used        int              `json:"used"`
	NextAt      int64            `json:"next_at"`
	Accounts    []WebsiteAccount `json:"accounts,omitempty"`
}
type WebsiteAccount struct {
	SignInPath       string `json:"sign_in_path,omitempty"`
	CredentialStatus string `json:"credential_status,omitempty"`
	ID               string `json:"id"`
	Name             string `json:"name"`
	Kind             string `json:"kind"`
	Username         string `json:"username,omitempty"`
	Secret           string `json:"secret,omitempty"`
}
type WebsiteAccountInfo struct {
	SignInPath       string `json:"sign_in_path,omitempty"`
	CredentialStatus string `json:"credential_status,omitempty"`
	ID               string `json:"id"`
	Name             string `json:"name"`
	Kind             string `json:"kind"`
}
type WebsiteStatus struct {
	PublicHTTPS bool                 `json:"public_https,omitempty"`
	StopStatus  int                  `json:"stop_status,omitempty"`
	Target      string               `json:"target"`
	IPs         []string             `json:"ips"`
	Approved    bool                 `json:"approved"`
	MaxRequests int                  `json:"max_requests"`
	IntervalMS  int                  `json:"interval_ms"`
	Used        int                  `json:"used"`
	Accounts    []WebsiteAccountInfo `json:"accounts"`
}
type WebsiteControl struct {
	PublicHTTPS bool            `json:"public_https,omitempty"`
	Session     string          `json:"session"`
	Action      string          `json:"action"`
	Target      string          `json:"target,omitempty"`
	IPs         []string        `json:"ips,omitempty"`
	MaxRequests int             `json:"max_requests,omitempty"`
	IntervalMS  int             `json:"interval_ms,omitempty"`
	Account     *WebsiteAccount `json:"account,omitempty"`
	AccountID   string          `json:"account_id,omitempty"`
}
type websiteStore struct {
	mu       sync.Mutex
	path     string
	key      []byte
	policies map[string]WebsitePolicy
}

var websiteReserved = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"}

func PublicWebsiteIP(value string) bool {
	ip, err := netip.ParseAddr(value)
	if err != nil || !ip.Is4() {
		return false
	}
	for _, value := range websiteReserved {
		if netip.MustParsePrefix(value).Contains(ip) {
			return false
		}
	}
	return true
}
func WebsiteURL(value string) (*url.URL, error) {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(u.Host, "\\\r\n\t") {
		return nil, errors.New("use an HTTPS URL without credentials, query parameters or fragments")
	}
	if u.Port() != "" {
		port, e := strconv.Atoi(u.Port())
		if e != nil || port < 1 || port > 65535 {
			return nil, errors.New("invalid HTTPS port")
		}
	}
	if strings.ContainsAny(u.Path, "\\\r\n\t\x00") || strings.Contains(u.Path, "//") || (u.Path != "" && u.Path != "/" && path.Clean(u.Path) != strings.TrimSuffix(u.Path, "/")) {
		return nil, errors.New("use an unambiguous website path without traversal")
	}
	for _, encoded := range []string{"%2f", "%5c", "%2e", "%25"} {
		if strings.Contains(strings.ToLower(u.EscapedPath()), encoded) {
			return nil, errors.New("encoded path separators and traversal are prohibited")
		}
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u, nil
}
func (b *Broker) openWebsiteStore(dir string) error {
	digest := sha256.Sum256([]byte("artex/website-store/v1\x00" + b.Token))
	s := &websiteStore{path: filepath.Join(dir, "website-policies.enc"), key: digest[:], policies: map[string]WebsitePolicy{}}
	info, statErr := os.Lstat(s.path)
	if statErr == nil && (!info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 2<<20) {
		return errors.New("website policy store must be a private regular file within size limits")
	}
	if statErr != nil && !os.IsNotExist(statErr) {
		return statErr
	}
	raw, err := os.ReadFile(s.path)
	if err == nil {
		if len(raw) > 2<<20 {
			return errors.New("website policy store exceeds limit")
		}
		block, _ := aes.NewCipher(s.key)
		gcm, _ := cipher.NewGCM(block)
		if len(raw) < gcm.NonceSize() {
			return errors.New("website policy store is invalid")
		}
		plain, e := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte("artex-website-v1"))
		if e != nil {
			return errors.New("website policy store cannot be decrypted; restore the original broker token")
		}
		if json.Unmarshal(plain, &s.policies) != nil || s.policies == nil {
			return errors.New("website policy store is invalid")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	b.web = s
	return nil
}
func (s *websiteStore) persist(policies map[string]WebsitePolicy) error {
	if s.path == "" {
		return errors.New("durable website policy storage is unavailable")
	}
	plain, err := json.Marshal(policies)
	if err != nil {
		return err
	}
	if len(plain) > 1<<20 {
		return errors.New("website policy capacity reached")
	}
	block, _ := aes.NewCipher(s.key)
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	raw := gcm.Seal(nonce, nonce, plain, []byte("artex-website-v1"))
	file, err := os.CreateTemp(filepath.Dir(s.path), ".website-")
	if err != nil {
		return err
	}
	name := file.Name()
	defer os.Remove(name)
	if _, err = file.Write(raw); err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(name, s.path); err != nil {
		return err
	}
	directory, err := os.Open(filepath.Dir(s.path))
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
func (s *websiteStore) snapshot() map[string]WebsitePolicy {
	out := map[string]WebsitePolicy{}
	for key, value := range s.policies {
		value.Accounts = append([]WebsiteAccount(nil), value.Accounts...)
		value.IPs = append([]string(nil), value.IPs...)
		out[key] = value
	}
	return out
}
func websiteStatus(policy WebsitePolicy) *WebsiteStatus {
	status := &WebsiteStatus{PublicHTTPS: policy.PublicHTTPS, StopStatus: policy.StopStatus, Target: policy.Target, IPs: append([]string(nil), policy.IPs...), Approved: policy.Approved, MaxRequests: policy.MaxRequests, IntervalMS: policy.IntervalMS, Used: policy.Used, Accounts: []WebsiteAccountInfo{}}
	if policy.PublicHTTPS {
		return status
	}
	for _, account := range policy.Accounts {
		status.Accounts = append(status.Accounts, WebsiteAccountInfo{ID: account.ID, Name: account.Name, Kind: account.Kind, SignInPath: account.SignInPath, CredentialStatus: account.CredentialStatus})
	}
	return status
}
func (b *Broker) websitePolicy(session string) (WebsitePolicy, bool) {
	if b.web == nil {
		return WebsitePolicy{}, false
	}
	b.web.mu.Lock()
	defer b.web.mu.Unlock()
	policy, ok := b.web.policies[session]
	return policy, ok
}
func (b *Broker) websiteControl(input WebsiteControl) (*WebsiteStatus, error) {
	if b.web == nil {
		return nil, errors.New("update the broker to enable managed website controls")
	}
	if !strings.HasPrefix(input.Session, "task-") || !sessionPattern.MatchString(input.Session) {
		return nil, errors.New("a valid task scope is required")
	}
	if input.Action != "status" {
		select {
		case b.gate <- struct{}{}:
			defer func() { <-b.gate }()
		default:
			return nil, errors.New("a worker request is in progress; pause and wait before changing access")
		}
	}
	b.web.mu.Lock()
	defer b.web.mu.Unlock()
	existing, found := b.web.policies[input.Session]
	if input.Action == "status" {
		if !found {
			return nil, nil
		}
		return websiteStatus(existing), nil
	}
	b.mu.Lock()
	active := false
	for _, run := range b.runs {
		if run.session == input.Session {
			active = true
			break
		}
	}
	b.mu.Unlock()
	if active {
		return nil, errors.New("pause the assessment and wait for its workers to close before changing access")
	}
	policy := existing
	policy.Accounts = append([]WebsiteAccount(nil), existing.Accounts...)
	switch input.Action {
	case "approve":
		policy.PublicHTTPS = policy.PublicHTTPS || input.PublicHTTPS
		if policy.PublicHTTPS && input.MaxRequests > PublicHTTPSMaxRequests {
			return nil, fmt.Errorf("Public HTTPS allows at most %d attempts", PublicHTTPSMaxRequests)
		}
		u, err := WebsiteURL(input.Target)
		if err != nil {
			return nil, err
		}
		if input.MaxRequests < 1 || input.MaxRequests > 200 || input.IntervalMS < 1000 || input.IntervalMS > 60000 {
			return nil, errors.New("use 1–200 requests and a 1–60 second minimum interval")
		}
		if len(input.IPs) < 1 || len(input.IPs) > 8 {
			return nil, errors.New("review between one and eight public IPv4 addresses")
		}
		unique := map[string]bool{}
		for _, ip := range input.IPs {
			if !PublicWebsiteIP(ip) || unique[ip] {
				return nil, errors.New("only unique public IPv4 destinations can be approved")
			}
			unique[ip] = true
			address := netip.MustParseAddr(ip)
			for _, cidr := range b.Policy.Management {
				prefix, e := netip.ParsePrefix(cidr)
				if e != nil || prefix.Contains(address) {
					return nil, errors.New("a destination is denied by the management policy")
				}
			}
		}
		if found && existing.Target != u.String() {
			return nil, errors.New("use a new assessment for a different target; existing credentials and budgets cannot be rebound")
		}
		policy.Target = u.String()
		policy.IPs = append([]string(nil), input.IPs...)
		sort.Strings(policy.IPs)
		policy.Approved = true
		policy.MaxRequests = input.MaxRequests
		policy.IntervalMS = input.IntervalMS
		if policy.Used > 0 {
			next := time.Now().Add(time.Duration(policy.IntervalMS) * time.Millisecond).UnixNano()
			if next > policy.NextAt {
				policy.NextAt = next
			}
		}
	case "revoke":
		if !found {
			return nil, errors.New("no managed approval exists")
		}
		policy.Approved = false
	case "clear_stop":
		if !found || !existing.Approved || existing.StopStatus == 0 {
			return nil, errors.New("no active website stop to clear")
		}
		policy.StopStatus = 0
	case "purge_credentials":
		if !found {
			return nil, nil
		}
		policy.Approved = false
		policy.Accounts = nil
	case "account_add", "account_refresh":
		if policy.PublicHTTPS {
			return nil, errors.New("Public HTTPS checks do not use test accounts")
		}
		if !found || !existing.Approved {
			return nil, errors.New("approve a target before adding test accounts")
		}
		if input.Account == nil || (input.Action == "account_add" && len(policy.Accounts) >= 2) {
			return nil, errors.New("at most two dedicated test accounts are supported")
		}
		account := *input.Account
		account.CredentialStatus = ""
		refreshIndex := -1
		if input.Action == "account_refresh" {
			for index, prior := range policy.Accounts {
				if prior.ID == input.AccountID {
					refreshIndex = index
					account.ID, account.Name, account.Kind = prior.ID, prior.Name, prior.Kind
					break
				}
			}
			if refreshIndex < 0 {
				return nil, errors.New("test account not found")
			}
		}
		if len(account.Name) < 1 || len(account.Name) > 64 || len(account.Secret) < 1 || len(account.Secret) > 4096 || len(account.Username) > 256 || strings.IndexFunc(account.Secret+account.Username+account.Name, unicode.IsControl) >= 0 {
			return nil, errors.New("enter a short account label and valid credential without control characters")
		}
		if account.Kind != "basic" && account.Kind != "bearer" && account.Kind != "cookie" {
			return nil, errors.New("choose HTTP Basic, bearer token or session cookie")
		}
		if account.Kind == "basic" && (account.Username == "" || strings.Contains(account.Username, ":")) {
			return nil, errors.New("HTTP Basic requires a username without colons")
		}
		if account.SignInPath != "" {
			u, err := url.Parse(account.SignInPath)
			if account.Kind != "cookie" || len(account.SignInPath) > 512 || err != nil || u.Path != account.SignInPath ||
				!strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") || strings.ContainsAny(u.Path, "?#\\") ||
				strings.IndexFunc(u.Path, unicode.IsControl) >= 0 {
				return nil, errors.New("enter a same-site sign-in path such as /login")
			}
		}
		if account.Kind == "cookie" {
			request, _ := http.NewRequest("GET", "https://example.invalid", nil)
			request.Header.Set("Cookie", account.Secret)
			if len(request.Cookies()) == 0 || len(request.Cookies()) != len(strings.Split(account.Secret, ";")) {
				return nil, errors.New("enter a valid Cookie header with name=value pairs")
			}
		}
		if refreshIndex >= 0 {
			policy.Accounts[refreshIndex] = account
			break
		}
		for _, prior := range policy.Accounts {
			if prior.Name == account.Name {
				return nil, errors.New("use a distinct label for each account")
			}
		}
		id := make([]byte, 12)
		if _, err := rand.Read(id); err != nil {
			return nil, err
		}
		account.ID = hex.EncodeToString(id)
		policy.Accounts = append(policy.Accounts, account)
	case "account_delete":
		if !found {
			return nil, errors.New("no managed approval exists")
		}
		accounts := []WebsiteAccount{}
		for _, account := range policy.Accounts {
			if account.ID != input.AccountID {
				accounts = append(accounts, account)
			}
		}
		if len(accounts) == len(policy.Accounts) {
			return nil, errors.New("test account not found")
		}
		policy.Accounts = accounts
	default:
		return nil, errors.New("unsupported website control action")
	}
	next := b.web.snapshot()
	next[input.Session] = policy
	if err := b.web.persist(next); err != nil {
		return nil, err
	}
	b.web.policies = next
	return websiteStatus(policy), nil
}
func (b *Broker) serveWebsiteControl(w http.ResponseWriter, r *http.Request) {
	var input WebsiteControl
	if decodeRequest(w, r, 16384, &input) != nil {
		http.Error(w, "invalid website control request", 400)
		return
	}
	result, err := b.websiteControl(input)
	if err != nil {
		http.Error(w, err.Error(), 409)
		return
	}
	_ = json.NewEncoder(w).Encode(Response{Website: result})
}
func WebsiteControlCall(ctx context.Context, input WebsiteControl) (*WebsiteStatus, error) {
	out, err := brokerCall(ctx, Request{WebsiteControl: &input}, "/v1/website-control", brokerCloseClient)
	return out.Website, err
}

// A reservation is durably charged before any network dispatch. The broker's
// foreground gate serializes calls across all workers, including spacing waits.
func (b *Broker) reserveWebsite(ctx context.Context, session string) (*WebsitePolicy, error) {
	if b.web == nil {
		return nil, errors.New("managed website storage is unavailable")
	}
	for {
		b.web.mu.Lock()
		policy, ok := b.web.policies[session]
		if !ok || !policy.Approved {
			b.web.mu.Unlock()
			return nil, errors.New("target approval is missing or revoked")
		}
		if policy.StopStatus != 0 {
			b.web.mu.Unlock()
			return nil, fmt.Errorf("website requests stopped after HTTP %d; operator review is required", policy.StopStatus)
		}
		if policy.Used >= policy.MaxRequests || (policy.PublicHTTPS && policy.Used >= PublicHTTPSMaxRequests) {
			b.web.mu.Unlock()
			return nil, errors.New("enforced website request budget exhausted")
		}
		delay := time.Until(time.Unix(0, policy.NextAt))
		if delay > 0 {
			b.web.mu.Unlock()
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
			continue
		}
		policy.Used++
		policy.NextAt = time.Now().Add(time.Duration(policy.IntervalMS) * time.Millisecond).UnixNano()
		next := b.web.snapshot()
		next[session] = policy
		if err := b.web.persist(next); err != nil {
			b.web.mu.Unlock()
			return nil, errors.New("cannot durably reserve a website request")
		}
		b.web.policies = next
		b.web.mu.Unlock()
		if policy.PublicHTTPS {
			policy.Accounts = nil
		}
		return &policy, nil
	}
}

// The foreground gate is held by the caller until the stop has been recorded.
func (b *Broker) stopWebsite(session string, status int) error {
	b.web.mu.Lock()
	defer b.web.mu.Unlock()
	next := b.web.snapshot()
	policy := next[session]
	policy.StopStatus = status
	next[session] = policy
	// Keep the stop in memory even if the disk is temporarily unavailable.
	b.web.policies = next
	return b.web.persist(next)
}

func (b *Broker) recordCredentialStatus(session, id, status string) error {
	if status != "rejected" && status != "sign_in_again" {
		return nil
	}
	b.web.mu.Lock()
	defer b.web.mu.Unlock()
	next := b.web.snapshot()
	policy := next[session]
	for i, account := range policy.Accounts {
		if account.ID != id || account.CredentialStatus == status {
			continue
		}
		policy.Accounts[i].CredentialStatus = status
		next[session] = policy
		if err := b.web.persist(next); err != nil {
			return err
		}
		b.web.policies = next
		break
	}
	return nil
}
