package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Only local startup settings grant access. The control response cannot
// supply or modify these values; procd restarts us on a UCI change.
type policy struct {
	rules   map[string]bool
	router  bool
	offline time.Duration
}

type decision struct {
	targets []string
	denied  int
	reason  string
}

func (d decision) state(p policy) string {
	switch {
	case len(p.rules) == 0:
		return "empty"
	case d.denied > 0 && len(d.targets) > 0:
		return "partial"
	case d.denied > 0:
		return "denied"
	case len(d.targets) == 0:
		return "waiting"
	default:
		return "active"
	}
}

var errConfig = errors.New("invalid remote configuration")
var errRevoked = errors.New("access revoked")
var errLocal = errors.New("invalid local forwarding policy")

func parsePolicy(rules, router, offline string) (policy, error) {
	p := policy{rules: make(map[string]bool), offline: 300 * time.Second}
	switch router {
	case "1":
		p.router = true
	case "", "0":
	default:
		return policy{}, errLocal
	}
	if offline != "" {
		n, err := strconv.Atoi(offline)
		if err != nil || n < 10 || n > 3600 {
			return policy{}, errLocal
		}
		p.offline = time.Duration(n) * time.Second
	}
	if rules == "" {
		return p, nil
	}
	items := strings.Split(rules, "|")
	if len(items) > 64 {
		return policy{}, errLocal
	}
	for _, s := range items {
		proto, addr, ok := strings.Cut(s, "://")
		if !ok || !supported(proto) {
			return policy{}, errLocal
		}
		ep, err := netip.ParseAddrPort(addr)
		if err != nil || !usable(ep.Addr()) || ep.Port() == 0 ||
			!strings.HasSuffix(addr, ":"+strconv.Itoa(int(ep.Port()))) {
			return policy{}, errLocal
		}
		key := proto + "://" + ep.String()
		if p.rules[key] {
			return policy{}, errLocal
		}
		p.rules[key] = true
	}
	return p, nil
}

func supported(s string) bool { return s == "tcp" || s == "http" || s == "https" }
func usable(ip netip.Addr) bool {
	if ip.Is4() {
		first := ip.As4()[0]
		if first == 0 || first >= 224 {
			return false
		}
	}
	return ip.IsValid() && ip.Zone() == "" && !ip.Is4In6() && (ip.IsLoopback() || ip.IsGlobalUnicast())
}

func controlOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", errors.New("invalid API origin")
	}
	ip, _ := netip.ParseAddr(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && ip.IsLoopback()) {
		return "", errors.New("API requires HTTPS")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

type addresses map[netip.Addr]bool

func localIPs() (addresses, error) {
	ips, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := make(addresses)
	for _, a := range ips {
		if n, ok := a.(*net.IPNet); ok {
			ip, ok := netip.AddrFromSlice(n.IP)
			if !ok {
				return nil, errLocal
			}
			out[ip.Unmap()] = true
		}
	}
	return out, nil
}

func (p policy) permits(target string, local addresses) string {
	if !p.rules[target] {
		return "not_allowed"
	}
	_, s, _ := strings.Cut(target, "://")
	ep, err := netip.ParseAddrPort(s)
	if err != nil {
		return "not_allowed"
	}
	if !p.router && (local == nil || ep.Addr().IsLoopback() || local[ep.Addr()]) {
		return "router_blocked"
	}
	return ""
}

func (p policy) stillPermitted(targets []string) bool {
	if p.router || len(targets) == 0 {
		return true
	}
	local, err := localIPs()
	if err != nil {
		return false
	}
	for _, target := range targets {
		if p.permits(target, local) != "" {
			return false
		}
	}
	return true
}

// Accept only the flat fields emitted by Service.renderForServer. We never
// give the original document, directives, templates or extra tables to frpc.
type fields map[string]string

func sections(raw string) ([]fields, error) {
	result := []fields{{}}
	lines := strings.Split(raw, "\n")
	for _, s := range lines {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if s == "[[proxies]]" {
			if len(result) > 512 {
				return nil, errConfig
			}
			result = append(result, fields{})
			continue
		}
		key, v, ok := strings.Cut(s, "=")
		key = strings.TrimSpace(key)
		v = strings.TrimSpace(v)
		f := result[len(result)-1]
		if _, dup := f[key]; dup || !ok || key == "" || v == "" || len(v) > 4096 {
			return nil, errConfig
		}
		f[key] = v
		if len(f) > 8 {
			return nil, errConfig
		}
	}
	return result, nil
}

func (f fields) str(key string) string {
	s := f[key]
	if len(s) < 3 || s[0] != '"' || s[len(s)-1] != '"' {
		return ""
	}
	s = s[1 : len(s)-1]
	for _, c := range s {
		if c < 33 || c > 126 || strings.ContainsRune("\\\"{}", c) {
			return ""
		}
	}
	return s
}

func (f fields) port(key string) uint16 {
	n, err := strconv.ParseUint(f[key], 10, 16)
	if err != nil || strconv.FormatUint(n, 10) != f[key] {
		return 0
	}
	return uint16(n)
}

var dnsLabel = regexp.MustCompile("^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")

// Pin DNS results before launching frpc. A relay must not point back to
// a LAN service. Only a loopback control fixture may use local relays.
func (a *agent) relayIP(ctx context.Context, host string, local addresses) (string, error) {
	u, err := url.Parse(a.apiURL)
	if err != nil || host == "" || len(host) > 253 {
		return "", errConfig
	}
	control, _ := netip.ParseAddr(u.Hostname())
	ip, err := netip.ParseAddr(host)
	if err == nil && ip.IsLoopback() && control.IsLoopback() && usable(ip) {
		return ip.String(), nil
	}
	if err != nil {
		for _, part := range strings.Split(host, ".") {
			if !dnsLabel.MatchString(part) {
				return "", errConfig
			}
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return "", errors.New("relay lookup failed")
		}
		ip = ips[0].Unmap()
	}
	if !usable(ip) || ip.IsPrivate() || ip.IsLoopback() || local == nil || local[ip] {
		return "", errConfig
	}
	return ip.String(), nil
}

func (a *agent) render(ctx context.Context, r relayConfiguration, local addresses, allowed, denied map[string]bool, d *decision) (string, error) {
	parts, err := sections(r.FRPCTOML)
	if err != nil {
		return "", err
	}
	h := parts[0]
	server, port, auth := h.str("serverAddr"), h.port("serverPort"), h.str("auth.token")
	if len(h) != 8 || server == "" || (r.ServerAddr != "" && server != r.ServerAddr) || port == 0 || auth == "" ||
		h.str("auth.method") != "token" || h["transport.tls.enable"] != "true" ||
		!deviceIDPattern.MatchString(a.deviceID) || h.str("user") != a.deviceID ||
		h.str("metadatas.device_id") != a.deviceID || a.deviceToken == "" || h.str("metadatas.device_token") != a.deviceToken {
		return "", errConfig
	}
	var routes strings.Builder
	names := make(map[string]bool)
	for _, f := range parts[1:] {
		name, proto, port := f.str("name"), f.str("type"), f.port("localPort")
		if len(f) != 5 || !supported(proto) || !deviceIDPattern.MatchString(name) || names[name] || port == 0 {
			return "", errConfig
		}
		names[name] = true
		remote, domain := f.port("remotePort"), f.str("subdomain")
		if (proto == "tcp" && remote == 0) || (proto != "tcp" && !dnsLabel.MatchString(domain)) {
			return "", errConfig
		}
		host := f.str("localIP")
		if host == "" {
			return "", errConfig
		}
		ip, err := netip.ParseAddr(host)
		target := proto + "://" + netip.AddrPortFrom(ip, port).String()
		reason := a.policy.permits(target, local)
		if err != nil || !usable(ip) {
			reason = "not_allowed"
		}
		if !a.policy.router && strings.HasPrefix(strings.ToLower(domain), "router-") {
			reason = "router_blocked"
		}
		if reason != "" {
			denied[name] = true
			if d.reason == "" || reason == "router_blocked" {
				d.reason = reason
			}
			continue
		}
		allowed[target] = true
		fmt.Fprintf(&routes, "\n[[proxies]]\nname = %q\ntype = %q\nlocalIP = %q\nlocalPort = %d\n", name, proto, ip.String(), port)
		if proto == "tcp" {
			fmt.Fprintf(&routes, "remotePort = %d\n", remote)
		} else {
			fmt.Fprintf(&routes, "subdomain = %q\n", domain)
		}
	}
	if routes.Len() == 0 {
		return "", nil
	}
	pinned, err := a.relayIP(ctx, server, local)
	if err != nil {
		return "", err
	}
	var config strings.Builder
	fmt.Fprintf(&config, "serverAddr = %q\nserverPort = %d\nuser = %q\n", pinned, port, a.deviceID)
	fmt.Fprintf(&config, "auth.method = \"token\"\nauth.token = %q\ntransport.tls.enable = true\n", auth)
	fmt.Fprintf(&config, "metadatas.device_token = %q\nmetadatas.device_id = %q\n", a.deviceToken, a.deviceID)
	config.WriteString(routes.String())
	return config.String(), nil
}

func (a *agent) authorize(ctx context.Context, input []relayConfiguration) ([]relayConfiguration, decision, error) {
	var result []relayConfiguration
	var d decision
	if len(a.policy.rules) == 0 {
		d.reason = "no_rules"
		return nil, d, nil
	}
	local, err := localIPs()
	if err != nil {
		return nil, d, errConfig
	}
	allowed, denied := make(map[string]bool), make(map[string]bool)
	for _, r := range input {
		cfg, err := a.render(ctx, r, local, allowed, denied, &d)
		if err != nil {
			return nil, decision{}, err
		}
		if cfg != "" {
			r.FRPCTOML = cfg
			result = append(result, r)
		}
	}
	for t := range allowed {
		d.targets = append(d.targets, t)
	}
	sort.Strings(d.targets)
	d.denied = len(denied)
	return result, d, nil
}
