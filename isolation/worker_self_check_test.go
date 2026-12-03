package isolation

import (
	"context"
	"strings"
	"testing"
)

func TestWorkerSelfCheckRefusesToStartNetworkedFixture(t *testing.T) {
	b := websiteBrokerFixture(t)
	var commands []string
	b.dockerFn = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		commands = append(commands, args[0])
		switch args[0] {
		case "create":
			if joined := " " + strings.Join(args, " ") + " "; !strings.Contains(joined, " --network none ") ||
				!strings.Contains(joined, " --pull=never ") || args[len(args)-1] != b.Image {
				t.Fatal("fixture must use the pinned local image with no networking")
			}
		case "inspect":
			return []byte("bridge\n"), nil
		case "rm":
		default:
			t.Fatalf("unexpected command after detecting network: %s", args[0])
		}
		return nil, nil
	}
	result := b.checkWorkerIsolation(t.Context())
	if result.Passed || strings.Join(commands, ",") != "create,inspect,rm" {
		t.Fatalf("fixture must fail before startup and be cleaned up: %v, %v", commands, result)
	}
}

func TestWorkerConnectivityRequiresInternalBridge(t *testing.T) {
	b := websiteBrokerFixture(t)
	var operations []string
	b.dockerFn = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		if args[0] != "network" {
			t.Fatalf("unexpected container operation: %s", args[0])
		}
		operations = append(operations, args[1])
		switch args[1] {
		case "create":
			if !strings.Contains(" "+strings.Join(args, " ")+" ", " --internal ") {
				t.Fatal("fixture network must be internal")
			}
		case "inspect":
			return []byte("false bridge false"), nil
		case "rm":
		default:
			t.Fatalf("unexpected network operation: %s", args[1])
		}
		return nil, nil
	}
	result := b.checkWorkerConnectivity(t.Context())
	if len(result) != len(workerProbeChecks) || !result[0].Skipped || strings.Join(operations, ",") != "create,inspect,rm" {
		t.Fatalf("fixture must reject the network before allocating containers: %v, %v", operations, result)
	}
}

func TestManagementDenyCountMatchesOnlyFixtureRejectRule(t *testing.T) {
	const rules = `[99:4000] -A OUTPUT -d 169.254.0.0/16 -j REJECT --reject-with icmp-port-unreachable
[1:60] -A OUTPUT -d 172.18.0.4/32 -j REJECT --reject-with icmp-port-unreachable
[0:0] -A OUTPUT -d 172.18.0.4/32 -p tcp -m tcp --dport 5001 -j ACCEPT`
	if count, found := managementDenyCount(rules, "172.18.0.4/32"); !found || count != 1 {
		t.Fatalf("got count %d, found=%t", count, found)
	}
	if _, found := managementDenyCount(rules, "172.18.0.5/32"); found {
		t.Fatal("matched a rule for another destination")
	}
}
