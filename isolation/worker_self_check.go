package isolation

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

// The API can request this fixed fixture through the authenticated broker.
// Only the broker can access Docker. No target options come from the caller.
var ErrWorkerSelfCheckBusy = errors.New("worker broker is busy")

func CheckWorkerIsolation(ctx context.Context) ([]LocalCheckResult, string, error) {
	out, err := brokerCall(ctx, Request{}, "/v1/worker-self-check", brokerCloseClient)
	if err != nil {
		return nil, "", err
	}
	if len(out.WorkerChecks) != 1+len(workerProbeChecks) || out.WorkerImageID == "" {
		return nil, "", errors.New("broker did not return a worker self-check result")
	}
	return out.WorkerChecks, out.WorkerImageID, nil
}

func (b *Broker) serveWorkerSelfCheck(w http.ResponseWriter, r *http.Request) {
	var input struct{}
	if decodeRequest(w, r, 64, &input) != nil {
		http.Error(w, "self-check accepts no options", http.StatusBadRequest)
		return
	}
	select {
	case b.gate <- struct{}{}:
		defer func() { <-b.gate }()
	default:
		http.Error(w, "worker broker is busy", http.StatusConflict)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	rules := b.checkWorkerIsolation(ctx)
	connectivity := b.checkWorkerConnectivity(ctx)
	_ = json.NewEncoder(w).Encode(Response{WorkerImageID: b.Image, WorkerChecks: append([]LocalCheckResult{rules}, connectivity...)})
}

func (b *Broker) checkWorkerIsolation(ctx context.Context) (result LocalCheckResult) {
	const target, deny, dns, port = "192.0.2.10", "169.254.0.0/16", "192.0.2.53", "5001"
	runID := NewRunID()
	name := "artex-worker-check-" + runID
	result = LocalCheckResult{Name: "Worker firewall and network isolation"}
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if _, err := b.dockerFn(cleanupCtx, nil, "rm", "-f", name); err != nil {
			// A failed create may have left nothing to remove.
			if _, inspectErr := b.dockerFn(cleanupCtx, nil, "inspect", name); inspectErr == nil || result.Passed {
				result.Passed = false
				result.Detail = "Could not confirm fixture cleanup. Check the Docker daemon."
			}
		}
	}()
	args := b.workerCreateArgs(name, "none", runID, "task-0", []string{target + "/32"}, []string{deny}, []string{dns})
	args = append(args, "-e", "WORKER_WEB_ONLY=1", "-e", "WORKER_WEB_PORT="+port, "--pull=never", b.Image)
	if _, err := b.dockerFn(ctx, nil, args...); err != nil {
		result.Skipped = true
		result.Detail = "Could not create the offline worker. Check the configured local worker image and Docker."
		return
	}
	// Verify the network mode before running any code in the fixture.
	mode, err := b.dockerFn(ctx, nil, "inspect", "--format", "{{.HostConfig.NetworkMode}}", name)
	if err != nil || strings.TrimSpace(string(mode)) != "none" {
		result.Detail = "Docker did not confirm network mode none. The fixture was not started."
		return
	}
	if _, err := b.dockerFn(ctx, nil, "start", name); err != nil {
		result.Skipped = true
		result.Detail = "The offline worker could not start. Check worker bootstrap and Docker."
		return
	}
	if !b.waitForSelfCheckWorker(ctx, name) {
		result.Skipped = true
		result.Detail = "The worker did not initialize its local socket within the self-check deadline."
		return
	}
	interfaces, err := b.dockerFn(ctx, nil, "exec", name, "ls", "-1", "/sys/class/net")

	if err != nil || strings.TrimSpace(string(interfaces)) != "lo" {
		result.Detail = "The offline worker did not have a loopback-only network namespace."
		return
	}
	ipv4, err4 := b.dockerFn(ctx, nil, "exec", "--user", "0:0", name, "iptables", "-S", "OUTPUT")
	ipv6, err6 := b.dockerFn(ctx, nil, "exec", "--user", "0:0", name, "ip6tables", "-S", "OUTPUT")
	want4 := []string{"-P OUTPUT DROP", "-A OUTPUT -o lo -j ACCEPT", "-A OUTPUT -d " + deny + " -j REJECT",
		"-A OUTPUT -d " + dns + "/32 -p udp -m udp --dport 53 -j ACCEPT",
		"-A OUTPUT -d " + dns + "/32 -p tcp -m tcp --dport 53 -j ACCEPT",
		"-A OUTPUT -d " + target + "/32 -p tcp -m tcp --dport " + port + " -j ACCEPT"}
	want6 := "-P OUTPUT DROP\n-A OUTPUT -o lo -j ACCEPT"
	// iptables renders the implicit reject type explicitly on some distributions.
	rules4 := strings.ReplaceAll(strings.TrimSpace(string(ipv4)), " --reject-with icmp-port-unreachable", "")
	if err4 != nil || err6 != nil || rules4 != strings.Join(want4, "\n") || strings.TrimSpace(string(ipv6)) != want6 {
		result.Detail = "Worker OUTPUT rules differed from the expected IPv4 and IPv6 policies. Review worker bootstrap rules."
		return
	}
	result.Passed = true
	result.Detail = "Docker networking was disabled and only loopback was present. IPv4 and IPv6 OUTPUT defaulted to DROP, with the expected management deny, DNS, and exact target TCP port rules. No traffic was sent."
	return
}

func (b *Broker) waitForSelfCheckWorker(ctx context.Context, name string) bool {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := b.dockerFn(ctx, nil, "exec", name, "test", "-S", "/tmp/artex-tool-worker.sock"); err == nil {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
	}
}
