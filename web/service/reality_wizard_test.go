package service

import (
	"crypto/tls"
	"encoding/json"
	"net"
	"net/url"
	"strings"
	"testing"
)

func TestCloudflareDetection(t *testing.T) {
	if !isCloudflareRemoteAddr("104.16.132.229:443") {
		t.Fatal("expected 104.16.132.229 to be detected as Cloudflare")
	}
	if !isCloudflareRemoteAddr("[2606:4700:3030::6815:1001]:443") {
		t.Fatal("expected 2606:4700:: IPv6 to be detected as Cloudflare")
	}
	if isCloudflareRemoteAddr("8.8.8.8:443") {
		t.Fatal("did not expect 8.8.8.8 to be flagged as Cloudflare")
	}
}

func TestParseRealityCandidateText(t *testing.T) {
	raw := `
# comment line
1,google.com
2045,www.oracle.com
https://fonts.googleapis.com/css2
dl.google.com:443
www.oracle.com
192.168.1.1
*.nvidia.com
`
	got := ParseRealityCandidateText(raw, 100)
	want := []string{
		"google.com",
		"www.oracle.com",
		"fonts.googleapis.com",
		"dl.google.com",
		"nvidia.com",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d domains %v, want %d %v", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("domain[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestResolveAndEnumerateNeighborCIDR(t *testing.T) {
	ipNet, err := resolveNeighborCIDR("195.201.10.42")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if ipNet.String() != "195.201.10.0/24" {
		t.Fatalf("got %s, want 195.201.10.0/24", ipNet.String())
	}
	hosts := enumerateCIDRHosts(ipNet)
	if len(hosts) != 254 {
		t.Fatalf("expected 254 host IPs, got %d", len(hosts))
	}

	if _, err := resolveNeighborCIDR("195.201.0.0/22"); err == nil {
		t.Fatal("expected /22 subnet to be rejected as too large")
	}
}

func TestExtractTLSClientHelloSNI(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		client := tls.Client(c1, &tls.Config{
			ServerName:         "wizard.test.example",
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
			MaxVersion:         tls.VersionTLS13,
		})
		_ = client.Handshake()
	}()

	sni, peeked, err := peekClientHelloSNI(c2)
	if err != nil {
		t.Fatalf("peekClientHelloSNI err: %v", err)
	}
	if sni != "wizard.test.example" {
		t.Fatalf("extracted SNI = %q, want %q", sni, "wizard.test.example")
	}
	if len(peeked) < 50 || peeked[0] != 0x16 {
		t.Fatalf("expected raw TLS ClientHello bytes to be preserved, got len=%d", len(peeked))
	}

	if got := extractTLSClientHelloSNI([]byte{0x17, 0x03, 0x03, 0x00, 0x01, 0x00}); got != "" {
		t.Fatalf("non-handshake record returned %q", got)
	}
	if got := extractTLSClientHelloSNI([]byte{0x16, 0x03}); got != "" {
		t.Fatalf("truncated record returned %q", got)
	}
}

func TestBuildRealityLabConfigAndLink(t *testing.T) {
	cfg := buildRealityLabXrayConfig("11111111-1111-1111-1111-111111111111", "priv-key", "abcd1234", []string{"fonts.googleapis.com", "www.oracle.com"}, []int{30001, 30002})
	if len(cfg.InboundConfigs) != 2 {
		t.Fatalf("expected 2 inbounds, got %d", len(cfg.InboundConfigs))
	}
	if cfg.InboundConfigs[0].Port != 30001 || cfg.InboundConfigs[1].Port != 30002 {
		t.Fatalf("unexpected loopback ports: %+v", cfg.InboundConfigs)
	}
	var stream map[string]any
	if err := json.Unmarshal(cfg.InboundConfigs[0].StreamSettings, &stream); err != nil {
		t.Fatalf("unmarshal streamSettings: %v", err)
	}
	rs := stream["realitySettings"].(map[string]any)
	if rs["target"] != "fonts.googleapis.com:443" {
		t.Fatalf("unexpected target: %v", rs["target"])
	}

	link := buildRealityLabVlessLink("11111111-1111-1111-1111-111111111111", "1.2.3.4", 8443, "pub-key", "fonts.googleapis.com", "abcd1234", 0)
	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatalf("parse link: %v", err)
	}
	q := parsed.Query()
	if q.Get("sni") != "fonts.googleapis.com" || q.Get("pbk") != "pub-key" || q.Get("sid") != "abcd1234" || q.Get("security") != "reality" || q.Get("flow") != "xtls-rprx-vision" {
		t.Fatalf("unexpected link query: %v", q)
	}
	if !strings.HasPrefix(parsed.Fragment, "TEST-01-") {
		t.Fatalf("unexpected link fragment: %q", parsed.Fragment)
	}
}

func TestGetRealityPresetDomains(t *testing.T) {
	all := GetRealityPresetDomains("all")
	if len(all) < 20 {
		t.Fatalf("expected >= 20 preset domains, got %d", len(all))
	}
}
