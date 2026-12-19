package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestSplitSubscriptionLinksPlainAndBase64(t *testing.T) {
	plain := strings.Join([]string{
		"# comment line",
		"// another comment",
		"",
		"vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=tls#NL-1",
		"ss://YWVzLTI1Ni1nY206c2VjcmV0@5.6.7.8:8388#DE-2",
		"not-a-valid-line",
	}, "\r\n")

	gotPlain := SplitSubscriptionLinks(plain)
	if len(gotPlain) != 2 {
		t.Fatalf("expected 2 plain links, got %d: %#v", len(gotPlain), gotPlain)
	}

	b64 := base64.StdEncoding.EncodeToString([]byte(plain))
	gotB64 := SplitSubscriptionLinks(b64)
	if len(gotB64) != 2 {
		t.Fatalf("expected 2 base64 links, got %d: %#v", len(gotB64), gotB64)
	}

	// URL-safe base64 without padding
	rawURLB64 := base64.RawURLEncoding.EncodeToString([]byte(plain))
	gotRawURLB64 := SplitSubscriptionLinks(rawURLB64)
	if len(gotRawURLB64) != 2 {
		t.Fatalf("expected 2 raw URL base64 links, got %d", len(gotRawURLB64))
	}
}

func TestParseShareLinkToOutboundProtocols(t *testing.T) {
	vmessJSON := `{"v":"2","ps":"VMess-WS","add":"vmess.example.com","port":"443","id":"22222222-2222-2222-2222-222222222222","aid":"0","net":"ws","type":"none","host":"cdn.example.com","path":"/ws","tls":"tls","sni":"vmess.example.com"}`
	vmessLink := "vmess://" + base64.StdEncoding.EncodeToString([]byte(vmessJSON))

	// Legacy SIP002 / full base64 SS link
	ssSIP002 := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:my-pass")) + "@198.51.100.10:8388#SS-SIP002"
	ssLegacy := "ss://" + base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:secret@198.51.100.11:8443")) + "#SS-Legacy"

	cases := []struct {
		name      string
		link      string
		wantProto string
		wantAddr  string
		wantPort  int
		wantRem   string
	}{
		{
			name:      "vless reality",
			link:      "vless://11111111-1111-1111-1111-111111111111@203.0.113.1:443?type=tcp&security=reality&pbk=pub123&fp=chrome&sni=example.com&sid=ab12&flow=xtls-rprx-vision#VLESS-DE",
			wantProto: "vless",
			wantAddr:  "203.0.113.1",
			wantPort:  443,
			wantRem:   "VLESS-DE",
		},
		{
			name:      "vmess base64",
			link:      vmessLink,
			wantProto: "vmess",
			wantAddr:  "vmess.example.com",
			wantPort:  443,
			wantRem:   "VMess-WS",
		},
		{
			name:      "trojan grpc",
			link:      "trojan://tr-pass@tr.example.com:8443?type=grpc&serviceName=trsvc&security=tls&sni=tr.example.com#Trojan-NL",
			wantProto: "trojan",
			wantAddr:  "tr.example.com",
			wantPort:  8443,
			wantRem:   "Trojan-NL",
		},
		{
			name:      "ss sip002",
			link:      ssSIP002,
			wantProto: "shadowsocks",
			wantAddr:  "198.51.100.10",
			wantPort:  8388,
			wantRem:   "SS-SIP002",
		},
		{
			name:      "ss legacy",
			link:      ssLegacy,
			wantProto: "shadowsocks",
			wantAddr:  "198.51.100.11",
			wantPort:  8443,
			wantRem:   "SS-Legacy",
		},
		{
			name:      "hy2",
			link:      "hy2://hy-pass@hy.example.com:443?sni=hy.example.com&insecure=1#HY2-FI",
			wantProto: "hysteria",
			wantAddr:  "hy.example.com",
			wantPort:  443,
			wantRem:   "HY2-FI",
		},
		{
			name:      "tuic",
			link:      "tuic://33333333-3333-3333-3333-333333333333:tuicpass@tuic.example.com:443?sni=tuic.example.com&congestion_control=bbr#TUIC-US",
			wantProto: "tuic",
			wantAddr:  "tuic.example.com",
			wantPort:  443,
			wantRem:   "TUIC-US",
		},
		{
			name:      "anytls",
			link:      "anytls://anypass@any.example.com:443?sni=any.example.com#AnyTLS",
			wantProto: "anytls",
			wantAddr:  "any.example.com",
			wantPort:  443,
			wantRem:   "AnyTLS",
		},
		{
			name:      "socks5",
			link:      "socks5://user1:pass1@192.0.2.50:1080#Socks-EU",
			wantProto: "socks",
			wantAddr:  "192.0.2.50",
			wantPort:  1080,
			wantRem:   "Socks-EU",
		},
		{
			name:      "wireguard",
			link:      "wireguard://privKey123=@198.51.100.99:51820?publickey=pubKey456=&address=10.0.0.2/32&mtu=1280#WG-FR",
			wantProto: "wireguard",
			wantAddr:  "198.51.100.99",
			wantPort:  51820,
			wantRem:   "WG-FR",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ParseShareLinkToOutbound(tc.link)
			if err != nil {
				t.Fatalf("ParseShareLinkToOutbound failed: %v", err)
			}
			if parsed.Protocol != tc.wantProto {
				t.Errorf("protocol = %q, want %q", parsed.Protocol, tc.wantProto)
			}
			if parsed.Address != tc.wantAddr {
				t.Errorf("address = %q, want %q", parsed.Address, tc.wantAddr)
			}
			if parsed.Port != tc.wantPort {
				t.Errorf("port = %d, want %d", parsed.Port, tc.wantPort)
			}
			if parsed.Remark != tc.wantRem {
				t.Errorf("remark = %q, want %q", parsed.Remark, tc.wantRem)
			}
			if parsed.Fingerprint == "" {
				t.Errorf("expected non-empty fingerprint")
			}
			var raw map[string]any
			if err := json.Unmarshal([]byte(parsed.OutboundJSON), &raw); err != nil {
				t.Errorf("invalid OutboundJSON: %v", err)
			}
			if tc.wantProto == "vless" {
				settings, _ := raw["settings"].(map[string]any)
				if settings["address"] != tc.wantAddr || int(settings["port"].(float64)) != tc.wantPort || settings["id"] == "" {
					t.Errorf("vless OutboundJSON must use flat settings (address/port/id), got %+v", settings)
				}
			}
		})
	}

	if _, err := ParseShareLinkToOutbound("http://1.2.3.4:80"); err == nil {
		t.Errorf("expected error for unsupported scheme")
	}
}

func TestBuildBatchTestXrayConfigAndPorts(t *testing.T) {
	p1, err := ParseShareLinkToOutbound("vless://11111111-1111-1111-1111-111111111111@203.0.113.1:443?security=tls#N1")
	if err != nil {
		t.Fatal(err)
	}
	p2, err := ParseShareLinkToOutbound("wireguard://privKey123=@198.51.100.99:51820?publickey=pubKey456=#WG1")
	if err != nil {
		t.Fatal(err)
	}

	nodes := []model.OutboundSubNode{
		{Id: 10, Protocol: p1.Protocol, OutboundJSON: p1.OutboundJSON},
		{Id: 11, Protocol: p2.Protocol, OutboundJSON: p2.OutboundJSON},
	}

	ports, err := allocateBatchPorts(len(nodes))
	if err != nil {
		t.Fatalf("allocateBatchPorts failed: %v", err)
	}
	if len(ports) != 2 || ports[0] == 0 || ports[1] == 0 || ports[0] == ports[1] {
		t.Fatalf("unexpected allocated ports: %#v", ports)
	}

	cfg, err := buildBatchTestXrayConfig(nodes, ports)
	if err != nil {
		t.Fatalf("buildBatchTestXrayConfig failed: %v", err)
	}
	if len(cfg.InboundConfigs) != 2 {
		t.Fatalf("expected 2 socks inbounds, got %d", len(cfg.InboundConfigs))
	}
	if cfg.InboundConfigs[0].Tag != "sub-in-10" || cfg.InboundConfigs[1].Tag != "sub-in-11" {
		t.Errorf("unexpected inbound tags: %s, %s", cfg.InboundConfigs[0].Tag, cfg.InboundConfigs[1].Tag)
	}

	var outbounds []map[string]any
	if err := json.Unmarshal(cfg.OutboundConfigs, &outbounds); err != nil {
		t.Fatalf("unmarshal OutboundConfigs: %v", err)
	}
	if len(outbounds) != 2 {
		t.Fatalf("expected 2 outbounds, got %d", len(outbounds))
	}
	if wgSettings, ok := outbounds[1]["settings"].(map[string]any); !ok || wgSettings["noKernelTun"] != true {
		t.Errorf("expected wireguard outbound noKernelTun=true in batch test config, got %#v", outbounds[1]["settings"])
	}
}

func TestRunProxySpeedProbeAndHelpers(t *testing.T) {
	if got := normalizeSpeedMB(0); got != 30 {
		t.Errorf("normalizeSpeedMB(0) = %d, want 30", got)
	}
	if got := normalizeSpeedMB(250); got != maxSpeedTestMB {
		t.Errorf("normalizeSpeedMB(250) = %d, want %d", got, maxSpeedTestMB)
	}
	if got := normalizeSubTestMode("speed"); got != subTestModeSpeed {
		t.Errorf("normalizeSubTestMode(speed) = %q", got)
	}
	if got := calcMbps(1_250_000, time.Second); got != 10 {
		t.Errorf("calcMbps(1.25MB, 1s) = %v, want 10", got)
	}

	const payloadSize = 512 * 1024
	var uploadedBytes int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/down":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("A"), payloadSize))
		case "/up":
			n, _ := io.Copy(io.Discard, r.Body)
			uploadedBytes = n
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dl, ul, err := runProxySpeedProbe(context.Background(), srv.Client(), srv.URL+"/down", srv.URL+"/up", payloadSize)
	if err != nil {
		t.Fatalf("runProxySpeedProbe returned error: %v", err)
	}
	if dl <= 0 || ul <= 0 {
		t.Errorf("expected positive dl/ul Mbps, got dl=%v ul=%v", dl, ul)
	}
	if uploadedBytes != payloadSize {
		t.Errorf("uploaded %d bytes, want %d", uploadedBytes, payloadSize)
	}

	if !isNodeModePass(model.OutboundSubNode{DownloadMbps: 12.5, UploadMbps: 6.2}, subTestModeSpeed) {
		t.Errorf("expected passing speed node to report pass")
	}
	if isNodeModePass(model.OutboundSubNode{DownloadMbps: 12.5, UploadMbps: -1}, subTestModeSpeed) {
		t.Errorf("expected partial failure speed node to report fail")
	}
}

func TestCollectTestableOutboundsAndSpeedStatus(t *testing.T) {
	raw := `[
		{"tag":"direct","protocol":"freedom"},
		{"tag":"blocked","protocol":"blackhole"},
		{"tag":"custom-bh","protocol":"blackhole"},
		{"tag":"","protocol":"vless"},
		{"tag":"edge-nl","protocol":"vless"}
	]`
	targets, err := collectTestableOutbounds(raw)
	if err != nil {
		t.Fatalf("collectTestableOutbounds failed: %v", err)
	}
	if len(targets) != 2 {
		t.Fatalf("expected 2 testable outbounds, got %d: %#v", len(targets), targets)
	}
	if targets[0].tag != "direct" || targets[1].tag != "edge-nl" {
		t.Errorf("unexpected target order/tags: %#v", targets)
	}

	var svc OutboundService
	if _, err := svc.StartOutboundSpeedBatch(`[{"tag":"blocked","protocol":"blackhole"}]`, 30); err == nil {
		t.Errorf("expected error when no testable outbounds exist")
	}
	st := svc.GetOutboundSpeedBatchStatus()
	if st.Running {
		t.Errorf("expected idle outbound speed batch status")
	}
}
