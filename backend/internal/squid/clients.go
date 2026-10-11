package squid

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

// Connecting the devices: how clients find the proxy (a proxy auto-config
// file, PAC, that browsers and Windows fetch from the panel, usually pushed to
// every domain computer by Group Policy), and an overview of who may use the
// proxy at all, worked out with the same evaluator as the "why?" tester, so it
// shows what squid really does rather than what one rule seems to say.

// ClientConfig is what the PAC file says.
type ClientConfig struct {
	// Proxies in the order clients try them ("host:port"); a second one is the
	// fallback when the first does not answer.
	Proxies []string `json:"proxies"`
	// BypassDomains are reached directly, without the proxy (internal sites).
	BypassDomains []string `json:"bypass_domains"`
	// BypassPrivate sends addresses in private ranges (10/8, 172.16/12,
	// 192.168/16) and plain host names directly.
	BypassPrivate bool `json:"bypass_private"`
	// DirectFallback lets clients go straight to the internet when no proxy
	// answers. Convenient, but it also skips every rule while the proxy is down.
	DirectFallback bool `json:"direct_fallback"`
	// PACEnabled serves /proxy.pac and /wpad.dat.
	PACEnabled bool `json:"pac_enabled"`
}

const (
	maxPACProxies = 5
	maxPACBypass  = 500
)

// ValidateClientConfig checks and normalises a configuration.
func ValidateClientConfig(c ClientConfig) (ClientConfig, error) {
	out := c
	out.Proxies = nil
	seen := map[string]bool{}
	for _, p := range c.Proxies {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		host, port, err := net.SplitHostPort(p)
		if err != nil {
			return c, fmt.Errorf("proxy %q: write it as host:port", p)
		}
		if err := validHost(host); err != nil {
			return c, fmt.Errorf("proxy %q: %v", p, err)
		}
		if _, err := validPort(port, 1); err != nil {
			return c, fmt.Errorf("proxy %q: %v", p, err)
		}
		p = net.JoinHostPort(strings.ToLower(host), port)
		if !seen[p] {
			seen[p] = true
			out.Proxies = append(out.Proxies, p)
		}
	}
	if len(out.Proxies) == 0 {
		return c, errors.New("at least one proxy (host:port) is needed")
	}
	if len(out.Proxies) > maxPACProxies {
		return c, fmt.Errorf("at most %d proxies", maxPACProxies)
	}

	out.BypassDomains = []string{}
	seenD := map[string]bool{}
	for _, d := range c.BypassDomains {
		if strings.TrimSpace(d) == "" {
			continue
		}
		n, err := normalizeDomain(d)
		if err != nil {
			return c, fmt.Errorf("bypass domain %q is not a domain", d)
		}
		n = strings.TrimPrefix(n, ".")
		if !seenD[n] {
			seenD[n] = true
			out.BypassDomains = append(out.BypassDomains, n)
		}
	}
	if len(out.BypassDomains) > maxPACBypass {
		return c, fmt.Errorf("at most %d bypass domains", maxPACBypass)
	}
	return out, nil
}

// RenderPAC writes the proxy auto-config script. Host names in the bypass list
// are compared as text and private ranges only for literal addresses, so the
// script never makes the browser wait for a DNS lookup.
func RenderPAC(c ClientConfig) string {
	var b strings.Builder
	b.WriteString("// Proxy auto-config made by Squid Admin. Change it in the panel, not here.\n")
	b.WriteString("function FindProxyForURL(url, host) {\n")
	b.WriteString("  host = host.toLowerCase();\n")
	if c.BypassPrivate {
		b.WriteString("  if (isPlainHostName(host) || host == \"localhost\" || dnsDomainIs(host, \".local\")) return \"DIRECT\";\n")
		b.WriteString("  if (/^\\d+\\.\\d+\\.\\d+\\.\\d+$/.test(host) && (isInNet(host, \"10.0.0.0\", \"255.0.0.0\") ||\n")
		b.WriteString("      isInNet(host, \"172.16.0.0\", \"255.240.0.0\") || isInNet(host, \"192.168.0.0\", \"255.255.0.0\") ||\n")
		b.WriteString("      isInNet(host, \"127.0.0.0\", \"255.0.0.0\"))) return \"DIRECT\";\n")
	}
	if len(c.BypassDomains) > 0 {
		quoted := make([]string, len(c.BypassDomains))
		for i, d := range c.BypassDomains {
			quoted[i] = strconv.Quote(d)
		}
		b.WriteString("  var direct = [" + strings.Join(quoted, ", ") + "];\n")
		b.WriteString("  for (var i = 0; i < direct.length; i++) {\n")
		b.WriteString("    if (host == direct[i] || dnsDomainIs(host, \".\" + direct[i])) return \"DIRECT\";\n")
		b.WriteString("  }\n")
	}
	parts := make([]string, 0, len(c.Proxies)+1)
	for _, p := range c.Proxies {
		parts = append(parts, "PROXY "+p)
	}
	if c.DirectFallback {
		parts = append(parts, "DIRECT")
	}
	b.WriteString("  return " + strconv.Quote(strings.Join(parts, "; ")) + ";\n")
	b.WriteString("}\n")
	return b.String()
}

// ClientStore keeps the configuration (one row).
type ClientStore struct{ db *sql.DB }

func NewClientStore(db *sql.DB) *ClientStore { return &ClientStore{db: db} }

// Get returns the stored configuration; saved is false when none was stored
// yet (the caller then offers a default).
func (s *ClientStore) Get() (cfg ClientConfig, saved bool, err error) {
	var raw string
	err = s.db.QueryRow(`SELECT config FROM client_config WHERE id = 1`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return ClientConfig{}, false, nil
	}
	if err != nil {
		return ClientConfig{}, false, err
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return ClientConfig{}, false, err
	}
	if cfg.BypassDomains == nil {
		cfg.BypassDomains = []string{}
	}
	return cfg, true, nil
}

// Save validates and stores a configuration.
func (s *ClientStore) Save(c ClientConfig) (ClientConfig, error) {
	c, err := ValidateClientConfig(c)
	if err != nil {
		return c, err
	}
	raw, _ := json.Marshal(c)
	_, err = s.db.Exec(`INSERT INTO client_config (id, config) VALUES (1, ?)
		ON CONFLICT(id) DO UPDATE SET config = excluded.config`, string(raw))
	return c, err
}

// ------------------------------------------------------------- overview

// Iface is one network of this server.
type Iface struct {
	Name string
	Net  *net.IPNet // the server's own address with its prefix
}

// virtualPrefixes are interface names of containers and bridges: real clients
// do not come from there.
var virtualPrefixes = []string{"lo", "docker", "br-", "veth", "virbr", "cni", "flannel", "podman", "lxc", "vmnet", "kube"}

func isVirtual(name string) bool {
	for _, p := range virtualPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// LocalIfaces lists this server's IPv4 networks.
func LocalIfaces() []Iface {
	var out []Iface
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
				out = append(out, Iface{Name: ifc.Name, Net: n})
			}
		}
	}
	return out
}

// Probe is what squid would do with a request from one place.
type Probe struct {
	Label    string `json:"label"`    // interface name, "internet" or "localhost"
	Network  string `json:"network"`  // CIDR the sample stands for
	Server   string `json:"server"`   // this server's own address there
	Sample   string `json:"sample"`   // the client address that was evaluated
	Virtual  bool   `json:"virtual"`  // container or bridge network
	Decision string `json:"decision"` // allow, deny, auth_required, unknown
	Rule     string `json:"rule"`     // the deciding http_access line
}

// AccessOverview summarises who may use the proxy.
type AccessOverview struct {
	Networks  []Probe  `json:"networks"`
	Internet  Probe    `json:"internet"`
	Localhost Probe    `json:"localhost"`
	Ports     []int    `json:"ports"`     // forward-proxy ports clients can use
	LocalNet  []string `json:"local_net"` // what the "localnet" ACL covers
	LANRule   bool     `json:"lan_rule"`  // http_access allow localnet is active
	Login     bool     `json:"login"`     // some login scheme is configured
}

// internetSample is a documentation address (TEST-NET-3): a client from the
// internet, which must never be allowed.
const internetSample = "203.0.113.50"

// sampleIn picks a client address inside n that is not the server's own.
func sampleIn(n *net.IPNet) string {
	ip := n.IP.To4()
	base := ip.Mask(n.Mask)
	ones, bits := n.Mask.Size()
	size := uint32(1) << uint(bits-ones)
	for _, off := range []uint32{10, 11, 2, 3} {
		if off >= size-1 {
			continue
		}
		c := make(net.IP, 4)
		v := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
		v += off
		c[0], c[1], c[2], c[3] = byte(v>>24), byte(v>>16), byte(v>>8), byte(v)
		if !c.Equal(ip) {
			return c.String()
		}
	}
	return ip.String()
}

// Overview evaluates a plain web request (no login) from a device on each of
// the server's networks, from the internet and from the server itself.
func Overview(content string, env PolicyEnv, ifaces []Iface) AccessOverview {
	p := ParsePolicy(content, env)
	probe := func(label, network, server, sample string, virtual bool) Probe {
		pr := Probe{Label: label, Network: network, Server: server, Sample: sample, Virtual: virtual, Decision: "unknown"}
		v, err := p.Evaluate(Request{SrcIP: sample, URL: "http://example.com/", Method: "GET"}, env)
		if err != nil {
			return pr
		}
		pr.Decision = v.Decision
		for _, r := range p.Rules {
			if r.Index == v.RuleIndex {
				pr.Rule = r.Raw
			}
		}
		return pr
	}

	o := AccessOverview{Networks: []Probe{}, Ports: []int{}, LocalNet: []string{}}
	for _, ifc := range ifaces {
		_, network, _ := net.ParseCIDR(ifc.Net.String())
		o.Networks = append(o.Networks, probe(ifc.Name, network.String(), ifc.Net.IP.String(), sampleIn(ifc.Net), isVirtual(ifc.Name)))
	}
	sort.SliceStable(o.Networks, func(i, j int) bool { return !o.Networks[i].Virtual && o.Networks[j].Virtual })
	o.Internet = probe("internet", "", "", internetSample, false)
	o.Localhost = probe("localhost", "127.0.0.0/8", "127.0.0.1", "127.0.0.1", false)

	if a := p.ACLs["localnet"]; a != nil && a.Type == "src" {
		o.LocalNet = append(o.LocalNet, a.Args...)
	}
	for _, r := range p.Rules {
		if r.Action == "allow" && len(r.Terms) == 1 && r.Terms[0].ACL == "localnet" && !r.Terms[0].Negate {
			o.LANRule = true
		}
	}
	o.Ports = ForwardPorts(content)
	for _, l := range strings.Split(content, "\n") {
		if f := strings.Fields(l); len(f) >= 3 && f[0] == "auth_param" && f[2] == "program" {
			o.Login = true
		}
	}
	return o
}

// ForwardPorts lists the ports of http_port lines that clients can set as
// their proxy (not intercept/tproxy ones, which take redirected traffic).
func ForwardPorts(content string) []int {
	var ports []int
	seen := map[int]bool{}
	for _, l := range strings.Split(content, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || f[0] != "http_port" {
			continue
		}
		transparent := false
		for _, o := range f[2:] {
			if o == "intercept" || o == "tproxy" || o == "transparent" {
				transparent = true
			}
		}
		spec := f[1]
		if i := strings.LastIndex(spec, ":"); i >= 0 {
			spec = spec[i+1:]
		}
		if n, err := strconv.Atoi(spec); err == nil && !transparent && !seen[n] {
			seen[n] = true
			ports = append(ports, n)
		}
	}
	if len(ports) == 0 && !strings.Contains(content, "http_port") {
		ports = append(ports, 3128) // squid's default
	}
	return ports
}

// DefaultClientConfig is offered before anything is saved: this server's
// first real address on the first forward port.
func DefaultClientConfig(ifaces []Iface, ports []int) ClientConfig {
	host := "127.0.0.1"
	for _, ifc := range ifaces {
		if !isVirtual(ifc.Name) {
			host = ifc.Net.IP.String()
			break
		}
	}
	port := 3128
	if len(ports) > 0 {
		port = ports[0]
	}
	return ClientConfig{
		Proxies:       []string{net.JoinHostPort(host, strconv.Itoa(port))},
		BypassDomains: []string{},
		BypassPrivate: true,
		PACEnabled:    true,
	}
}
