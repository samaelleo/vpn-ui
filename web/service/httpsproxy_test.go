package service

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestParseProxyBasicAuth(t *testing.T) {
	hdr := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:s3cr:et"))
	user, pass, ok := parseProxyBasicAuth(hdr)
	if !ok || user != "alice" || pass != "s3cr:et" {
		t.Fatalf("unexpected parse result: user=%q pass=%q ok=%v", user, pass, ok)
	}
	for _, bad := range []string{
		"",
		"Bearer abc",
		"Basic !!!",
		"Basic " + base64.StdEncoding.EncodeToString([]byte("nocolon")),
		"Basic " + base64.StdEncoding.EncodeToString([]byte(":emptyuser")),
	} {
		if _, _, ok := parseProxyBasicAuth(bad); ok {
			t.Fatalf("expected failure for %q", bad)
		}
	}
}

func TestSplitHostPortDefault(t *testing.T) {
	h, p, err := splitHostPortDefault("example.com:8443", "443")
	if err != nil || h != "example.com" || p != 8443 {
		t.Fatalf("got %q %d %v", h, p, err)
	}
	h, p, err = splitHostPortDefault("example.com", "443")
	if err != nil || h != "example.com" || p != 443 {
		t.Fatalf("got %q %d %v", h, p, err)
	}
	if _, _, err := splitHostPortDefault("example.com:99999", "443"); err == nil {
		t.Fatal("expected error for invalid port")
	}
}

func TestHttpsProxyGetSocksConfig(t *testing.T) {
	var svc HttpsProxyService
	inbound := &model.Inbound{
		Id:       42,
		Tag:      "hp-42",
		Protocol: model.HTTPSPROXY,
		Settings: `{
			"clients": [
				{"id":"alice","password":"pw1","email":"alice@test","enable":true},
				{"id":"bob","password":"pw2","email":"bob@test","enable":false},
				{"id":"empty","password":"","email":"empty@test","enable":true}
			]
		}`,
	}
	cfg := svc.GetSocksConfig(inbound)
	if cfg == nil {
		t.Fatal("expected non-nil socks config")
	}
	if cfg.Port != 12342 || cfg.Tag != "hp-42" || cfg.Protocol != "socks" {
		t.Fatalf("unexpected socks config header: %+v", cfg)
	}
	var st struct {
		Auth     string `json:"auth"`
		UDP      bool   `json:"udp"`
		Accounts []struct {
			User string `json:"user"`
			Pass string `json:"pass"`
		} `json:"accounts"`
	}
	if err := json.Unmarshal(cfg.Settings, &st); err != nil {
		t.Fatalf("unmarshal socks settings: %v", err)
	}
	if st.Auth != "password" || st.UDP || len(st.Accounts) != 1 || st.Accounts[0].User != "alice@test" {
		t.Fatalf("unexpected socks settings: %+v", st)
	}

	emptyInb := &model.Inbound{Id: 43, Tag: "hp-43", Protocol: model.HTTPSPROXY, Settings: `{"clients":[]}`}
	if svc.GetSocksConfig(emptyInb) != nil {
		t.Fatal("expected nil socks config when no active clients")
	}
}

func TestHttpsProxyManagerAdmitAndCollect(t *testing.T) {
	m := newHttpsProxyManager()
	c1, c2 := net.Pipe()
	c3, c4 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	defer c3.Close()
	defer c4.Close()

	acct := m.acctFor(7, "alice@test")
	s1 := &httpsProxySession{inboundId: 7, email: "alice@test", srcIP: "1.1.1.1", conn: c1, acct: acct}
	s2 := &httpsProxySession{inboundId: 7, email: "alice@test", srcIP: "2.2.2.2", conn: c3, acct: acct}

	if ev, ok := m.admit(s1, 1, "reject"); !ok || len(ev) != 0 {
		t.Fatalf("s1 should be admitted: ok=%v ev=%d", ok, len(ev))
	}
	if _, ok := m.admit(s2, 1, "reject"); ok {
		t.Fatal("s2 should be rejected at limit=1 with reject strategy")
	}
	ev, ok := m.admit(s2, 1, "accept")
	if !ok || len(ev) != 1 || ev[0] != s1 {
		t.Fatalf("s2 should evict s1 with accept strategy: ok=%v ev=%v", ok, ev)
	}

	acct.up.Add(120)
	acct.down.Add(340)
	got := m.collect()
	if len(got) != 1 || got[0].InboundId != 7 || got[0].Email != "alice@test" || got[0].Up != 120 || got[0].Down != 340 {
		t.Fatalf("unexpected collected traffic: %+v", got)
	}
	if again := m.collect(); len(again) != 0 {
		t.Fatalf("expected empty second collect, got %+v", again)
	}
}

func TestHttpsProxyShareLink(t *testing.T) {
	link := httpsProxyShareLink("alice", "p@ss:1", "proxy.example.com", 443, "Main HTTPS")
	expected := "https://alice:p%40ss%3A1@proxy.example.com:443#Main+HTTPS"
	if link != expected {
		t.Fatalf("got %q, want %q", link, expected)
	}
}
