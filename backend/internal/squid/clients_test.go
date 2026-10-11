package squid

import (
	"net"
	"path/filepath"
	"strings"
	"testing"

	"squidadmin/backend/internal/db"
)

func iface(t *testing.T, name, cidr string) Iface {
	t.Helper()
	ip, n, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatal(err)
	}
	n.IP = ip
	return Iface{Name: name, Net: n}
}

func TestValidateClientConfig(t *testing.T) {
	c, err := ValidateClientConfig(ClientConfig{
		Proxies:       []string{" Proxy1.Corp.Local:3128 ", "10.0.0.6:3128", "proxy1.corp.local:3128", ""},
		BypassDomains: []string{"https://intranet.corp.local/x", ".corp.local", "", "corp.local"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.Proxies, ",") != "proxy1.corp.local:3128,10.0.0.6:3128" {
		t.Errorf("proxies: %v", c.Proxies)
	}
	if strings.Join(c.BypassDomains, ",") != "intranet.corp.local,corp.local" {
		t.Errorf("bypass: %v", c.BypassDomains)
	}
	for _, bad := range [][]string{{}, {"proxy"}, {"proxy:0"}, {"bad host:3128"}, {"a:1", "b:1", "c:1", "d:1", "e:1", "f:1"}} {
		if _, err := ValidateClientConfig(ClientConfig{Proxies: bad}); err == nil {
			t.Errorf("%v must be refused", bad)
		}
	}
	if _, err := ValidateClientConfig(ClientConfig{Proxies: []string{"p:3128"}, BypassDomains: []string{"not a domain"}}); err == nil {
		t.Error("a bad bypass domain must be refused")
	}
}

func TestRenderPAC(t *testing.T) {
	pac := RenderPAC(ClientConfig{Proxies: []string{"proxy1:3128", "proxy2:3128"}, BypassDomains: []string{"corp.local"}, BypassPrivate: true})
	for _, want := range []string{
		`return "PROXY proxy1:3128; PROXY proxy2:3128";`,
		`var direct = ["corp.local"];`,
		`isInNet(host, "10.0.0.0", "255.0.0.0")`,
		`isPlainHostName(host)`,
	} {
		if !strings.Contains(pac, want) {
			t.Errorf("PAC lacks %q:\n%s", want, pac)
		}
	}
	if strings.Contains(pac, "DIRECT\";\n}") {
		t.Error("no direct fallback unless asked for: it would skip every rule while the proxy is down")
	}
	pac = RenderPAC(ClientConfig{Proxies: []string{"p:1"}, DirectFallback: true})
	if !strings.Contains(pac, `return "PROXY p:1; DIRECT";`) || strings.Contains(pac, "isInNet") || strings.Contains(pac, "var direct") {
		t.Errorf("minimal PAC:\n%s", pac)
	}
	// isInNet only ever sees literal addresses: no DNS lookups from the PAC.
	if pac := RenderPAC(ClientConfig{Proxies: []string{"p:1"}, BypassPrivate: true}); !strings.Contains(pac, `/^\d+\.\d+\.\d+\.\d+$/.test(host) && (isInNet`) {
		t.Errorf("isInNet must be guarded:\n%s", pac)
	}
}

func TestClientStoreRoundTrip(t *testing.T) {
	conn, err := db.Open(filepath.Join(t.TempDir(), "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	s := NewClientStore(conn)
	if _, saved, err := s.Get(); err != nil || saved {
		t.Fatalf("empty store: saved=%v err=%v", saved, err)
	}
	if _, err := s.Save(ClientConfig{Proxies: []string{"nope"}}); err == nil {
		t.Fatal("invalid config must not be saved")
	}
	in := ClientConfig{Proxies: []string{"10.0.0.5:3128"}, BypassDomains: []string{"corp.local"}, PACEnabled: true}
	if _, err := s.Save(in); err != nil {
		t.Fatal(err)
	}
	got, saved, err := s.Get()
	if err != nil || !saved || got.Proxies[0] != "10.0.0.5:3128" || !got.PACEnabled || got.BypassDomains[0] != "corp.local" {
		t.Fatalf("got %+v %v %v", got, saved, err)
	}
}

const overviewConf = `acl localnet src 10.0.0.0/8
acl localnet src 192.168.0.0/16
http_access deny !Safe_ports
http_access allow localhost
http_access allow localnet
http_access deny all
http_port 3128
http_port 3129 intercept
`

func clientsEnv() PolicyEnv {
	env := NewPolicyEnv("blocked_sites")
	env.LookupIP = func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("93.184.216.34")}, nil }
	return env
}

func TestOverviewSaysWhoCanUseTheProxy(t *testing.T) {
	ifs := []Iface{iface(t, "docker0", "172.17.0.1/16"), iface(t, "eth0", "10.1.2.5/24")}
	conf := strings.Replace(overviewConf, "http_access deny !Safe_ports\n", "", 1)
	o := Overview(conf, clientsEnv(), ifs)

	if len(o.Networks) != 2 || o.Networks[0].Label != "eth0" || o.Networks[1].Virtual != true {
		t.Fatalf("real networks first, containers marked: %+v", o.Networks)
	}
	eth := o.Networks[0]
	if eth.Network != "10.1.2.0/24" || eth.Server != "10.1.2.5" || eth.Sample != "10.1.2.10" || eth.Decision != "allow" || eth.Rule != "http_access allow localnet" {
		t.Errorf("eth0: %+v", eth)
	}
	if o.Networks[1].Decision != "deny" {
		t.Errorf("172.17/16 is not in localnet: %+v", o.Networks[1])
	}
	if o.Internet.Decision != "deny" || o.Internet.Sample != internetSample {
		t.Errorf("the internet must be refused: %+v", o.Internet)
	}
	if o.Localhost.Decision != "allow" {
		t.Errorf("localhost: %+v", o.Localhost)
	}
	if !o.LANRule || o.Login || strings.Join(o.LocalNet, ",") != "10.0.0.0/8,192.168.0.0/16" {
		t.Errorf("summary: %+v", o)
	}
	if len(o.Ports) != 1 || o.Ports[0] != 3128 {
		t.Errorf("intercept ports are not for clients: %v", o.Ports)
	}
}

func TestOverviewWithLoginAndAnOpenProxy(t *testing.T) {
	ifs := []Iface{iface(t, "eth0", "10.1.2.5/24")}
	login := strings.Replace(overviewConf, "http_access allow localnet\n",
		"auth_param basic program /x /y\nacl users proxy_auth REQUIRED\nhttp_access allow users\n", 1)
	login = strings.Replace(login, "http_access deny !Safe_ports\n", "", 1)
	o := Overview(login, clientsEnv(), ifs)
	if o.Networks[0].Decision != "auth_required" || !o.Login || o.LANRule {
		t.Errorf("login: %+v", o)
	}

	open := "http_access allow all\n"
	if o := Overview(open, clientsEnv(), ifs); o.Internet.Decision != "allow" {
		t.Errorf("an open proxy must show as allowed from the internet: %+v", o.Internet)
	}
}

func TestSampleIsNeverTheServerItself(t *testing.T) {
	for cidr, want := range map[string]string{
		"10.1.2.10/24":   "10.1.2.11",
		"10.1.2.5/24":    "10.1.2.10",
		"172.20.10.3/28": "172.20.10.10",
		"192.168.1.1/30": "192.168.1.2",
	} {
		if got := sampleIn(iface(t, "x", cidr).Net); got != want {
			t.Errorf("%s: %s, want %s", cidr, got, want)
		}
	}
}

func TestDefaultClientConfig(t *testing.T) {
	c := DefaultClientConfig([]Iface{iface(t, "docker0", "172.17.0.1/16"), iface(t, "wlan0", "172.20.10.3/28")}, []int{3128})
	if c.Proxies[0] != "172.20.10.3:3128" || !c.PACEnabled || !c.BypassPrivate || c.DirectFallback {
		t.Errorf("%+v", c)
	}
}
