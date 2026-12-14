package main

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const testDevice = "f0000000-0000-4000-8000-000000000001"
const header = "serverAddr = \"127.0.0.1\"\nserverPort = 7000\nuser = \"" + testDevice + "\"\nauth.method = \"token\"\nauth.token = \"fixture\"\ntransport.tls.enable = true\nmetadatas.device_token = \"sample\"\nmetadatas.device_id = \"" + testDevice + "\"\n"

func route(id int, proto, address string, port int) string {
	opt := "subdomain = \"service\""
	if proto == "tcp" {
		opt = "remotePort = 20001"
	}
	return fmt.Sprintf("\n[[proxies]]\nname = \"d0000000-0000-4000-8000-%012d\"\ntype = %q\nlocalIP = %q\nlocalPort = %d\n%s\n", id, proto, address, port, opt)
}

func fixture(t *testing.T, rules, router string) *agent {
	t.Helper()
	p, err := parsePolicy(rules, router, "")
	if err != nil {
		t.Fatal(err)
	}
	return &agent{policy: p, apiURL: "http://127.0.0.1", deviceID: testDevice, deviceToken: "sample"}
}

func TestLocalScope(t *testing.T) {
	p, err := parsePolicy("", "", "")
	if err != nil || len(p.rules) != 0 || p.router || p.offline != 300*time.Second {
		t.Fatal("unsafe defaults")
	}
	for _, bad := range []string{
		"tcp://0.1.2.3:22", "tcp://240.0.0.1:22", "http://10.0.0.1:080",
		"http://10.0.0.1:80|http://10.0.0.1:80",
		"http://127.0.0.1", "http://localhost:80", "*:80", "tcp://127.0.0.1:0", "tcp://[::ffff:127.0.0.1]:80", "tcp://ip:80", "http://0.0.0.0:8080", "tcp://169.254.1.3:80", "http://[fe80::1%eth0]:80", "http://[ff02::1]:80", "tcp://1.1.1.1:65536", "udp://127.0.0.1:80", "tcp://127.0.0.1:22|", "https://10.0.0.1:443/path", strings.Repeat("tcp://10.0.0.1:22|", 64) + "tcp://10.0.0.1:22",
	} {
		if _, err := parsePolicy(bad, "0", "60"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, s := range []string{"0", "9", "3601", "-1", "nan"} {
		if _, err := parsePolicy("", "1", s); err == nil {
			t.Errorf("accepted TTL %q", s)
		}
	}
	if _, err := parsePolicy("", "true", "30"); err == nil {
		t.Fatal("invalid router flag")
	}
	if _, err := controlOrigin("http://example.org"); err == nil {
		t.Fatal("plaintext remote API")
	}
	if _, err := controlOrigin("https://example.org"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"http://127.0.0.1@elsewhere.test", "ftp://127.0.0.1", "https://example.test?a=b"} {
		if _, err := controlOrigin(bad); err == nil {
			t.Fatal(bad)
		}
	}
}

func TestGrantAndFilter(t *testing.T) {
	grant := "http://10.0.0.8:8080"
	ok := route(1, "http", "10.0.0.8", 8080)
	tests := []struct {
		label, rules, router, raw, state, reason string
		count                                    int
	}{
		{"empty", "", "1", ok, "empty", "no_rules", 0},
		{"only rule", grant, "0", ok, "active", "", 1},
		{"none assigned", grant, "0", "", "waiting", "", 0},
		{"ip", grant, "0", route(1, "http", "10.0.0.9", 8080), "denied", "not_allowed", 0},
		{"port", grant, "0", route(1, "http", "10.0.0.8", 8081), "denied", "not_allowed", 0},
		{"protocol", grant, "0", route(1, "tcp", "10.0.0.8", 8080), "denied", "not_allowed", 0},
		{"extra", grant, "0", ok + route(2, "http", "10.0.0.9", 8080), "partial", "not_allowed", 1},
		{"management", grant, "0", strings.Replace(ok, "service", "router-sample", 1), "denied", "router_blocked", 0},
		{"loopback", "http://127.0.0.1:8080", "0", route(1, "http", "127.0.0.1", 8080), "denied", "router_blocked", 0},
		{"allow router", "http://127.0.0.1:8080", "1", route(1, "http", "127.0.0.1", 8080), "active", "", 1},
		{"ipv6", "https://[fd00::1]:443", "0", route(1, "https", "fd00::1", 443), "active", "", 1},
		{"ipv6 loopback", "https://[::1]:443", "0", route(1, "https", "::1", 443), "denied", "router_blocked", 0},
		{"tcp", "tcp://10.0.0.8:22", "0", route(1, "tcp", "10.0.0.8", 22), "active", "", 1},
		{"host", grant, "0", route(1, "http", "localhost", 8080), "denied", "not_allowed", 0},
	}
	for _, tt := range tests {
		t.Run(tt.label, func(t *testing.T) {
			a := fixture(t, tt.rules, tt.router)
			for _, n := range []int{1, 2} {
				var input []relayConfiguration
				for i := 0; i < n; i++ {
					input = append(input, relayConfiguration{RelayNode: fmt.Sprintf("node%d", i), FRPCTOML: header + tt.raw})
				}
				out, d, err := a.authorize(context.Background(), input)
				if err != nil || d.state(a.policy) != tt.state || d.reason != tt.reason || len(out) != n*tt.count || len(d.targets) != tt.count {
					t.Fatalf("decision %+v relay count %d err %v", d, len(out), err)
				}
				for _, cfg := range out {
					if strings.Count(cfg.FRPCTOML, "[[proxies]]") != 1 || strings.Contains(cfg.FRPCTOML, "10.0.0.9") {
						t.Fatal("unexpected route")
					}
				}
			}
		})
	}
	p := fixture(t, grant, "0").policy
	if p.permits(grant, addresses{netip.MustParseAddr("10.0.0.8"): true}) != "router_blocked" || p.permits(grant, nil) == "" {
		t.Fatal("unknown or changed local address")
	}
}

func TestRejectAmbiguousConfig(t *testing.T) {
	a := fixture(t, "tcp://10.0.0.8:22", "0")
	good := header + route(1, "tcp", "10.0.0.8", 22)
	for i, raw := range []string{
		good + "unknown = true\n", good + "localPort = 80\n", good + "[other]\n", good + "[[proxies]]\n",
		strings.Replace(good, "true", "false", 1), strings.Replace(good, "fixture", "{{ .Envs.VALUE }}", 1), strings.Replace(good, "sample", "wrong", 1),
		strings.Replace(good, "serverPort = 7000", "serverPort = 0", 1), strings.Replace(good, "127.0.0.1", "192.168.0.1", 1),
		strings.Replace(good, "tcp", "udp", 1), strings.Replace(good, "localPort = 22", "localPort = 22.0", 1), good + route(1, "tcp", "10.0.0.8", 22),
		good + "plugin.type = \"unsupported\"\n", strings.Replace(good, "auth.method", "auth.other", 1),
	} {
		out, _, err := a.authorize(context.Background(), []relayConfiguration{{FRPCTOML: good}, {FRPCTOML: raw}})
		if err == nil || len(out) != 0 {
			t.Errorf("case %d accepted", i)
		}
	}
	a.apiURL = "https://api.example.org"
	if _, _, err := a.authorize(context.Background(), []relayConfiguration{{FRPCTOML: good}}); err == nil {
		t.Fatal("remote service selected loopback relay")
	}
}
