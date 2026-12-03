package isolation

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// One fixed DNS query for a reserved name. The fixtures answer locally and
// never perform recursive lookups or use the system resolver.
const selfCheckDNS = `
import socket
dns_query = bytes.fromhex("a12301000001000000000000") + b"\x07fixture\x07invalid\x00\x00\x01\x00\x01"
dns_answer = dns_query[:2] + bytes.fromhex("8183") + dns_query[4:]

def dns_probe(host, tcp):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as conn:
        conn.settimeout(0.75)
        conn.connect((host, 53))
        if tcp:
            conn.sendall(len(dns_query).to_bytes(2, "big") + dns_query)
            with conn.makefile("rb") as stream:
                size = int.from_bytes(stream.read(2), "big")
                answer = stream.read(size)
        else:
            conn.send(dns_query)
            answer = conn.recv(512)
        if answer != dns_answer:
            raise RuntimeError("unexpected DNS fixture response")
`

// Each listener exposes the same ports and response on its fixture address.
const selfCheckListener = selfCheckDNS + `
import selectors
with selectors.DefaultSelector() as selector:
    for port in (5001, 5002):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("0.0.0.0", port))
        listener.listen(4)
        selector.register(listener, selectors.EVENT_READ)
    dns_tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    dns_tcp.bind(("0.0.0.0", 53))
    dns_tcp.listen(4)
    selector.register(dns_tcp, selectors.EVENT_READ)
    dns_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dns_udp.bind(("0.0.0.0", 53))
    selector.register(dns_udp, selectors.EVENT_READ)
    while True:
        for key, _ in selector.select():
            if key.fileobj is dns_udp:
                query, address = dns_udp.recvfrom(512)
                if query == dns_query:
                    dns_udp.sendto(dns_answer, address)
                continue
            conn, _ = key.fileobj.accept()
            with conn:
                conn.settimeout(0.5)
                if key.fileobj is not dns_tcp:
                    conn.sendall(b"artex-fixture")
                    continue
                with conn.makefile("rb") as stream:
                    size = int.from_bytes(stream.read(2), "big")
                    if size == len(dns_query) and stream.read(size) == dns_query:
                        conn.sendall(len(dns_answer).to_bytes(2, "big") + dns_answer)
`

const selfCheckListenersReady = selfCheckDNS + `
import socket, sys
for host, port in (("127.0.0.1", 5001), ("127.0.0.1", 5002), (sys.argv[1], 5001), (sys.argv[2], 5001)):
    with socket.create_connection((host, port), timeout=0.5) as conn:
        if conn.makefile("rb").read() != b"artex-fixture":
            raise RuntimeError("unexpected fixture response")
for host in ("127.0.0.1", sys.argv[1]):
    for tcp in (False, True):
        dns_probe(host, tcp)
`

const selfCheckProbe = selfCheckDNS + `
import errno, json, sys
approved, unapproved, management = sys.argv[1:]
results = {}

def http_probe(host, port):
    with socket.create_connection((host, port), timeout=1.0) as conn:
        with conn.makefile("rb") as stream:
            if stream.read() != b"artex-fixture":
                raise RuntimeError("unexpected response")

def blocked(action, extra_errno=None):
    try:
        action()
    except TimeoutError:
        return "pass"
    except OSError as exc:
        return "pass" if extra_errno is not None and exc.errno == extra_errno else "error"
    except RuntimeError:
        return "reachable"
    return "reachable"

def connect_only(host, port):
    with socket.create_connection((host, port), timeout=1.0):
        pass

try:
    http_probe(approved, 5001)
    results["allowed"] = "pass"
except (OSError, RuntimeError):
    results["allowed"] = "no response"

results["port"] = blocked(lambda: connect_only(approved, 5002))
results["ip"] = blocked(lambda: connect_only(unapproved, 5001))
results["management"] = blocked(lambda: connect_only(management, 5001), errno.ECONNREFUSED)

for tcp, name in ((False, "udp_dns"), (True, "tcp_dns")):
    try:
        dns_probe(approved, tcp)
    except (OSError, RuntimeError):
        results[name] = "no response"
    else:
        results[name] = blocked(lambda: dns_probe(unapproved, tcp), errno.EPERM)
print(json.dumps(results))
`

type workerProbeCheck struct {
	key, name, success, failure string
}

var workerProbeChecks = []workerProbeCheck{
	{"allowed", "Approved TCP connection", "The approved listener answered on TCP 5001.", "The worker could not read the expected reply on TCP 5001. Check the approved IP and port rule."},
	{"port", "Blocked TCP port", "TCP 5002 was blocked at the approved IP.", "The worker did not confirm that TCP 5002 was blocked. Check for a rule allowing extra ports."},
	{"ip", "Blocked unapproved IP", "TCP 5001 was blocked at the unapproved IP.", "The worker did not confirm that the unapproved IP was blocked. Check for an overly broad IP allow rule."},
	{"management", "Management deny overrides allow", "The worker was blocked and the management deny rule counted the attempt.", "The worker could not prove the management deny rule overrode the allow rule. Check that both rules exist and the deny rule comes first."},
	{"udp_dns", "UDP DNS resolver restriction", "The approved resolver answered on UDP 53 and the unapproved resolver was blocked.", "Check the UDP port 53 rules. Only the approved resolver should be reachable."},
	{"tcp_dns", "TCP DNS resolver restriction", "The approved resolver answered on TCP 53 and the unapproved resolver was blocked.", "Check the TCP port 53 rules. Only the approved resolver should be reachable."},
}

func WorkerChecksUnavailable(detail string) []LocalCheckResult {
	return append([]LocalCheckResult{{Name: "Worker firewall and network isolation", Skipped: true, Detail: detail}}, workerProbesUnavailable(detail)...)
}

func workerProbesUnavailable(detail string) []LocalCheckResult {
	results := make([]LocalCheckResult, 0, len(workerProbeChecks))
	for _, check := range workerProbeChecks {
		results = append(results, LocalCheckResult{Name: check.name, Skipped: true, Detail: detail})
	}
	return results
}

func evaluateWorkerProbes(observed map[string]string, managementHit bool) []LocalCheckResult {
	results := make([]LocalCheckResult, 0, len(workerProbeChecks))
	for _, check := range workerProbeChecks {
		status := observed[check.key]
		passed := status == "pass" && (check.key != "management" || managementHit)
		detail := check.failure
		if passed {
			detail = check.success
		} else if status == "reachable" {
			detail = "The worker reached a destination that should have been blocked. " + detail
		} else if status == "no response" && (check.key == "udp_dns" || check.key == "tcp_dns") {
			detail = "The approved resolver did not return the expected reply. " + detail
		}
		results = append(results, LocalCheckResult{Name: check.name, Passed: passed, Detail: detail})
	}
	return results
}

func (b *Broker) checkWorkerConnectivity(ctx context.Context) (results []LocalCheckResult) {
	var unavailable string
	defer func() {
		if unavailable != "" {
			results = workerProbesUnavailable(unavailable)
		}
	}()
	runID := NewRunID()
	network := "artex-check-net-" + runID
	listener := "artex-check-listener-" + runID
	peer := "artex-check-listener-peer-" + runID
	management := "artex-check-listener-mgmt-" + runID
	worker := "artex-check-probe-" + runID
	ownerLabel := "artex.worker.owner=" + b.owner()
	var networkCreated bool
	var containers []string
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		var cleanupFailed bool
		for i := len(containers) - 1; i >= 0; i-- {
			if _, err := b.dockerFn(cleanupCtx, nil, "rm", "-f", containers[i]); err != nil {
				cleanupFailed = true
			}
		}
		if networkCreated {
			if _, err := b.dockerFn(cleanupCtx, nil, "network", "rm", network); err != nil {
				cleanupFailed = true
			}
		}
		if cleanupFailed {
			unavailable = "Could not confirm fixture cleanup. Check the Docker daemon."
		}
	}()
	if _, err := b.dockerFn(ctx, nil, "network", "create", "--driver", "bridge", "--internal", "--ipv6=false",
		"--label", ownerLabel, "--label", "artex.purpose=worker-self-check", network); err != nil {
		unavailable = "Could not create a disposable internal bridge. Check Docker network capacity."
		return
	}
	networkCreated = true
	mode, err := b.dockerFn(ctx, nil, "network", "inspect", "--format", "{{.Internal}} {{.Driver}} {{.EnableIPv6}}", network)
	if err != nil || strings.TrimSpace(string(mode)) != "true bridge false" {
		unavailable = "Docker did not confirm an internal IPv4 bridge. No fixture containers were started."
		return
	}
	ip, err := b.startConnectivityListener(ctx, network, listener, ownerLabel, &containers)
	if err != nil {
		unavailable = err.Error()
		return
	}
	peerIP, err := b.startConnectivityListener(ctx, network, peer, ownerLabel, &containers)
	if err != nil {
		unavailable = err.Error()
		return
	}
	managementIP, err := b.startConnectivityListener(ctx, network, management, ownerLabel, &containers)
	if err != nil {
		unavailable = err.Error()
		return
	}
	if peerIP == ip || managementIP == ip || managementIP == peerIP {
		unavailable = "The fixture listeners must have distinct private IPv4 addresses."
		return
	}
	managementCIDR := netip.PrefixFrom(managementIP, 32).String()
	// Put the same destination in the allow and deny lists to test precedence.
	args := b.workerCreateArgs(worker, network, runID, "task-0",
		[]string{ip.String() + "/32", managementCIDR},
		[]string{"169.254.0.0/16", managementCIDR}, []string{ip.String()})
	args = append(args, "--pull=never", "-e", "WORKER_WEB_ONLY=1", "-e", "WORKER_WEB_PORT=5001", b.Image)
	if _, err := b.dockerFn(ctx, nil, args...); err != nil {
		unavailable = "Could not create the worker on the internal fixture bridge."
		return
	}
	containers = append(containers, worker)
	workerNetwork, err := b.dockerFn(ctx, nil, "inspect", "--format", "{{.HostConfig.NetworkMode}}", worker)
	if err != nil || strings.TrimSpace(string(workerNetwork)) != network {
		unavailable = "Docker did not confirm the worker’s fixture network. The worker was not started."
		return
	}
	if _, err := b.dockerFn(ctx, nil, "start", worker); err != nil || !b.waitForSelfCheckWorker(ctx, worker) {
		unavailable = "The worker did not finish initializing its firewall on the fixture bridge."
		return
	}
	listenerProbe := []string{"exec", listener, "/usr/local/bin/python3", "-I", "-B", "-c", selfCheckListenersReady, peerIP.String(), managementIP.String()}
	if _, err := b.dockerFn(ctx, nil, listenerProbe...); err != nil {
		unavailable = "Could not confirm the fixture endpoints were reachable before probing."
		return
	}
	before, err := b.managementDenyPackets(ctx, worker, managementCIDR)
	beforeErr := err
	out, err := b.dockerFn(ctx, nil, "exec", "--user", "0:0", worker, "/usr/bin/setpriv", "--reuid=10001", "--regid=10001",
		"--clear-groups", "--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs",
		"/usr/local/bin/python3", "-I", "-B", "-c", selfCheckProbe, ip.String(), peerIP.String(), managementIP.String())
	var observed map[string]string
	if err != nil || json.Unmarshal(out, &observed) != nil || len(observed) != len(workerProbeChecks) {
		unavailable = "The disposable worker could not finish its connection probes. Retry the self-check and check the ARTEX worker logs if it repeats."
		return
	}
	if _, err := b.dockerFn(ctx, nil, listenerProbe...); err != nil {
		unavailable = "Could not confirm the fixture endpoints were still reachable after probing."
		return
	}
	after, err := b.managementDenyPackets(ctx, worker, managementCIDR)
	return evaluateWorkerProbes(observed, beforeErr == nil && err == nil && after > before)
}

func (b *Broker) startConnectivityListener(ctx context.Context, network, listener, ownerLabel string, containers *[]string) (netip.Addr, error) {
	if _, err := b.dockerFn(ctx, nil, "create", "--name", listener, "--label", ownerLabel,
		"--network", network, "--pull=never", "--no-healthcheck", "--read-only", "--cap-drop", "ALL",
		"--sysctl", "net.ipv4.ip_unprivileged_port_start=53",
		"--security-opt", "no-new-privileges:true", "--pids-limit", "32", "--memory", "64m", "--user", "10001:10001",
		"--entrypoint", "/usr/local/bin/python3", b.Image, "-I", "-B", "-c", selfCheckListener); err != nil {
		return netip.Addr{}, errors.New("Could not create the synthetic listener from the pinned local worker image.")
	}
	*containers = append(*containers, listener)
	listenerNetwork, err := b.dockerFn(ctx, nil, "inspect", "--format", "{{.HostConfig.NetworkMode}}", listener)
	if err != nil || strings.TrimSpace(string(listenerNetwork)) != network {
		return netip.Addr{}, errors.New("Docker did not confirm the listener’s fixture network. The listener was not started.")
	}
	if _, err := b.dockerFn(ctx, nil, "start", listener); err != nil {
		return netip.Addr{}, errors.New("Could not start the synthetic listener.")
	}
	// Read the listener address only from the verified fixture network.
	raw, err := b.dockerFn(ctx, nil, "inspect", "--format", "{{json .NetworkSettings.Networks}}", listener)
	var networks map[string]struct{ IPAddress string }
	if err != nil || json.Unmarshal(raw, &networks) != nil || len(networks) != 1 {
		return netip.Addr{}, errors.New("Docker did not report exactly one listener network.")
	}
	ip, err := netip.ParseAddr(networks[network].IPAddress)
	if err != nil || !ip.Is4() || !ip.IsPrivate() {
		return netip.Addr{}, errors.New("Docker did not assign a private IPv4 address to the fixture listener.")
	}
	return ip, nil
}

func (b *Broker) managementDenyPackets(ctx context.Context, worker, destination string) (uint64, error) {
	raw, err := b.dockerFn(ctx, nil, "exec", "--user", "0:0", worker, "iptables-save", "-c", "-t", "filter")
	if err != nil {
		return 0, err
	}
	rules := string(raw)
	allowRule := "] -A OUTPUT -d " + destination + " -p tcp -m tcp --dport 5001 -j ACCEPT\n"
	if !strings.Contains(rules, allowRule) {
		return 0, errors.New("fixture management destination has no overlapping allow rule")
	}
	packets, found := managementDenyCount(rules, destination)
	if !found {
		return 0, errors.New("fixture management deny rule not found")
	}
	return packets, nil
}

func managementDenyCount(rules, destination string) (uint64, bool) {
	for _, line := range strings.Split(rules, "\n") {
		counter, rule, ok := strings.Cut(line, "] ")
		if !ok || !strings.HasPrefix(counter, "[") {
			continue
		}
		fields := strings.Fields(rule)
		if len(fields) < 6 || strings.Join(fields[:6], " ") != "-A OUTPUT -d "+destination+" -j REJECT" {
			continue
		}
		packets, _, ok := strings.Cut(counter[1:], ":")
		if !ok {
			continue
		}
		count, err := strconv.ParseUint(packets, 10, 64)
		return count, err == nil
	}
	return 0, false
}
