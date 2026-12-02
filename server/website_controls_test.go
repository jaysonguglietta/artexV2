package server

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWebsiteResolverPinsOnlyPublicHTTPSIPv4(t *testing.T) {
	target, ips, err := resolveWebsiteTarget(context.Background(), "https://93.184.216.34:5001/app/")
	if err != nil || target != "https://93.184.216.34:5001/app/" || len(ips) != 1 || ips[0] != "93.184.216.34" {
		t.Fatal(target, ips, err)
	}
	for _, u := range []string{"http://93.184.216.34", "https://127.0.0.1/", "https://169.254.169.254/", "https://10.0.0.1/"} {
		if _, _, err := resolveWebsiteTarget(context.Background(), u); err == nil {
			t.Fatal("accepted", u)
		}
	}
}

func TestWebsiteControlRequiresAuthenticationOwnershipAndReviewedDNS(t *testing.T) {
	s, f, request := trafficEvidenceServer(t)
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || finding == nil || finding.TaskID == nil {
		t.Fatal("missing task", err)
	}
	id := fmt.Sprint(*finding.TaskID)
	if err = s.m.SetTaskPaused(id, true); err != nil {
		t.Fatal(err)
	}
	route := "/api/tasks/" + id + "/website"
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest("POST", route, strings.NewReader(`{"action":"revoke"}`)))
	if w.Code != 401 {
		t.Fatal("unauthenticated mutation", w.Code)
	}
	for _, body := range []string{`{"action":"approve","target":"https://93.184.216.34/"}`, `{"action":"approve","authorized":true,"target":"https://127.0.0.1/","ips":["127.0.0.1"]}`, `{"action":"revoke","session":"task-other"}`, `{"action":"revoke"} {}`} {
		r := request("POST", route, body)
		if r.Code != 400 {
			t.Fatal(r.Code, r.Body.String())
		}
	}
	r := request("POST", route, `{"action":"approve","authorized":true,"target":"https://93.184.216.34/","ips":["93.184.216.35"]}`)
	if r.Code != 409 || !strings.Contains(r.Body.String(), "review") {
		t.Fatal(r.Code, r.Body.String())
	}
	r = request("POST", route+"/resolve", `{"target":"https://93.184.216.34:5001/"}`)
	if r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
}
