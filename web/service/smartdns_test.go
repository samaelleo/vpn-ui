package service

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/xray"
	"github.com/miekg/dns"
)

func TestSmartDnsDomainMatcher(t *testing.T) {
	m := compileSmartDnsMatcher(
		[]string{"ai"},
		[]string{"example.com", "*.custom.net", "regexp:^api-[0-9]+\\.dev\\.io$"},
		[]string{"*.ir", "blocked.openai.com"},
		[]string{"full:dns.panel.example"},
	)

	cases := []struct {
		q    string
		want bool
	}{
		{"chatgpt.com.", true},
		{"sub.openai.com.", true},
		{"example.com.", true},
		{"app.custom.net.", true},
		{"custom.net.", true},
		{"api-12.dev.io.", true},
		{"blocked.openai.com.", false},
		{"google.ir.", false},
		{"dns.panel.example.", false},
		{"localhost.", false},
		{"wikipedia.org.", false},
	}
	for _, tc := range cases {
		if got := m.ShouldIntercept(tc.q); got != tc.want {
			t.Errorf("ShouldIntercept(%q) = %v, want %v", tc.q, got, tc.want)
		}
	}

	wild := compileSmartDnsMatcher([]string{"all"}, nil, []string{"*.ir"}, nil)
	if !wild.ShouldIntercept("anything.com.") {
		t.Error("wildcard 'all' preset should match anything.com")
	}
	if wild.ShouldIntercept("bank.ir.") {
		t.Error("bypass '*.ir' must override wildcard 'all'")
	}
}

func TestSmartDnsLiveUdpAndDohQueries(t *testing.T) {
	newInboundDB(t)

	// Start a mock upstream DNS server on an ephemeral 127.0.0.1 UDP port.
	pcUp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock upstream: %v", err)
	}
	upstreamAddr := pcUp.LocalAddr().String()
	upSrv := &dns.Server{
		PacketConn: pcUp,
		Net:        "udp",
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			resp := new(dns.Msg)
			resp.SetReply(r)
			if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4(93, 184, 216, 34),
				})
			}
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = upSrv.ActivateAndServe() }()
	defer upSrv.Shutdown()

	dnsPort := freeTestPort(t)
	dotPort := freeTestPort(t)
	dohPort := freeTestPort(t)
	settingsJSON, err := json.Marshal(map[string]any{
		"dnsEnable":       true,
		"dotEnable":       false,
		"dotPort":         dotPort,
		"dohEnable":       true,
		"dohPort":         dohPort,
		"dohTls":          false,
		"dohDomain":       "dns.example.com",
		"tlsUseFile":      true,
		"replyIp":         "62.60.132.130",
		"upstream":        upstreamAddr,
		"outboundTag":     "wg-out",
		"presets":         []string{"ai"},
		"domains":         []string{"custom.example"},
		"bypassDomains":   []string{"*.ir"},
		"proxyPorts":      []int{80, 443},
		"allowPublicDns":  false,
		"autoRegisterDoh": true,
		"ipTtlHours":      24,
		"externalProxy":   []any{},
		"clients": []map[string]any{
			{"id": "alice@test", "email": "alice@test", "enable": true, "subId": "sub-alice-1", "limitIp": 2},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ib := &model.Inbound{
		UserId:   1,
		Enable:   true,
		Listen:   "127.0.0.1",
		Port:     dnsPort,
		Protocol: model.SMARTDNS,
		Tag:      "inbound-smartdns-test",
		Settings: string(settingsJSON),
	}
	if err := database.GetDB().Create(ib).Error; err != nil {
		t.Fatal(err)
	}

	svc := &SmartDnsService{}
	if err := svc.RestartServices(); err != nil {
		t.Fatalf("RestartServices: %v", err)
	}
	defer svc.StopServices()

	// Wait briefly for UDP + DoH listeners to bind.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !svc.AnyRunning() {
		time.Sleep(15 * time.Millisecond)
	}
	if !svc.AnyRunning() {
		t.Fatalf("expected SmartDNS listeners running, warnings=%q", svc.StatusDetail())
	}

	udpClient := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
	dnsAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(dnsPort))

	// 1. Unauthorized IP on plain DNS must receive REFUSED when allowPublicDns=false.
	q := new(dns.Msg)
	q.SetQuestion("chatgpt.com.", dns.TypeA)
	r, _, err := udpClient.Exchange(q, dnsAddr)
	if err != nil {
		t.Fatalf("UDP query before registration failed: %v", err)
	}
	if r.Rcode != dns.RcodeRefused {
		t.Fatalf("unauthorized UDP query Rcode = %d, want REFUSED (%d)", r.Rcode, dns.RcodeRefused)
	}

	// 2. Register 127.0.0.1 for alice@test; now A query for chatgpt.com returns replyIp 62.60.132.130.
	if _, err := svc.RegisterClientIPBySubId("sub-alice-1", ib.Id, "127.0.0.1", "sub", "test"); err != nil {
		t.Fatalf("RegisterClientIPBySubId: %v", err)
	}
	r, _, err = udpClient.Exchange(q, dnsAddr)
	if err != nil {
		t.Fatalf("UDP query after registration failed: %v", err)
	}
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) == 0 {
		t.Fatalf("expected A record answer, got rcode=%d answers=%d", r.Rcode, len(r.Answer))
	}
	aRec, ok := r.Answer[0].(*dns.A)
	if !ok || aRec.A.String() != "62.60.132.130" {
		t.Fatalf("got A record %v, want 62.60.132.130", r.Answer[0])
	}

	// 3. AAAA query on matched domain must return NOERROR with empty Answer (prevents IPv6 leak).
	q6 := new(dns.Msg)
	q6.SetQuestion("chatgpt.com.", dns.TypeAAAA)
	r6, _, err := udpClient.Exchange(q6, dnsAddr)
	if err != nil {
		t.Fatalf("UDP AAAA query failed: %v", err)
	}
	if r6.Rcode != dns.RcodeSuccess || len(r6.Answer) != 0 {
		t.Fatalf("expected NODATA for intercepted AAAA, got rcode=%d answers=%d", r6.Rcode, len(r6.Answer))
	}

	// 4. Bypass domain forwards to mock upstream and gets upstream IP 93.184.216.34.
	qb := new(dns.Msg)
	qb.SetQuestion("bank.ir.", dns.TypeA)
	rb, _, err := udpClient.Exchange(qb, dnsAddr)
	if err != nil {
		t.Fatalf("UDP bypass query failed: %v", err)
	}
	if len(rb.Answer) == 0 || rb.Answer[0].(*dns.A).A.String() != "93.184.216.34" {
		t.Fatalf("bypass query got %v, want upstream 93.184.216.34", rb.Answer)
	}

	// 5. Authenticated DoH POST /dns-query/sub-alice-1 succeeds.
	qDoh := new(dns.Msg)
	qDoh.SetQuestion("custom.example.", dns.TypeA)
	wire, err := qDoh.Pack()
	if err != nil {
		t.Fatal(err)
	}
	respHTTP, err := http.Post("http://127.0.0.1:"+strconv.Itoa(dohPort)+"/dns-query/sub-alice-1", "application/dns-message", bytes.NewReader(wire))
	if err != nil {
		t.Fatalf("DoH POST failed: %v", err)
	}
	defer respHTTP.Body.Close()
	if respHTTP.StatusCode != http.StatusOK {
		t.Fatalf("DoH status = %d, want 200", respHTTP.StatusCode)
	}
	respWire, _ := io.ReadAll(respHTTP.Body)
	var dohMsg dns.Msg
	if err := dohMsg.Unpack(respWire); err != nil {
		t.Fatalf("unpack DoH response: %v", err)
	}
	if len(dohMsg.Answer) == 0 || dohMsg.Answer[0].(*dns.A).A.String() != "62.60.132.130" {
		t.Fatalf("DoH response answer = %v, want 62.60.132.130", dohMsg.Answer)
	}
}

func TestSmartDnsIpLimitStrategiesAndExpiry(t *testing.T) {
	newInboundDB(t)
	db := database.GetDB()

	ib := &model.Inbound{
		UserId:          1,
		Enable:          true,
		Port:            15301,
		Protocol:        model.SMARTDNS,
		Tag:             "inbound-sd-limit",
		IPLimit:         2,
		IPLimitStrategy: "reject",
		Settings:        `{"ipTtlHours":24,"clients":[{"id":"u@test","email":"u@test","enable":true,"subId":"sub-u","limitIp":2},{"id":"v@test","email":"v@test","enable":true,"subId":"sub-v","limitIp":2}]}`,
	}
	if err := db.Create(ib).Error; err != nil {
		t.Fatal(err)
	}

	svc := &SmartDnsService{}
	if _, err := svc.RegisterClientIPBySubId("sub-u", ib.Id, "203.0.113.1", "sub", ""); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	if _, err := svc.RegisterClientIPBySubId("sub-u", ib.Id, "203.0.113.2", "sub", ""); err != nil {
		t.Fatal(err)
	}
	// 3rd IP must fail with ErrSmartDnsIpLimitReached under "reject".
	if _, err := svc.RegisterClientIPBySubId("sub-u", ib.Id, "203.0.113.3", "sub", ""); !errors.Is(err, ErrSmartDnsIpLimitReached) {
		t.Fatalf("expected ErrSmartDnsIpLimitReached under reject, got %v", err)
	}

	// Switch strategy to "accept": oldest IP (203.0.113.1) is evicted automatically.
	ib.IPLimitStrategy = "accept"
	if err := db.Save(ib).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RegisterClientIPBySubId("sub-u", ib.Id, "203.0.113.3", "sub", ""); err != nil {
		t.Fatalf("expected accept strategy to evict oldest IP, got %v", err)
	}
	rows, err := svc.AdminListClientIPs(ib.Id, "u@test")
	if err != nil || len(rows) != 2 {
		t.Fatalf("expected 2 active rows after eviction, got %d (err=%v)", len(rows), err)
	}
	for _, r := range rows {
		if r.IP == "203.0.113.1" {
			t.Fatalf("expected oldest IP 203.0.113.1 to be evicted, still present: %+v", rows)
		}
	}

	// Registering 203.0.113.2 onto sub-v transfers ownership cleanly (unique public IP invariant).
	if _, err := svc.RegisterClientIPBySubId("sub-v", ib.Id, "203.0.113.2", "sub", ""); err != nil {
		t.Fatal(err)
	}
	rowsU, _ := svc.AdminListClientIPs(ib.Id, "u@test")
	if len(rowsU) != 1 || rowsU[0].IP != "203.0.113.3" {
		t.Fatalf("expected IP reassignment to leave u@test with [203.0.113.3], got %+v", rowsU)
	}

	// Expiry enforcement removes past-due entries.
	_ = db.Model(&model.DnsClientIP{}).Where("ip = ?", "203.0.113.3").Update("expires_at", time.Now().Add(-time.Minute).UnixMilli()).Error
	svc.EnforceExpiredAndDisabled()
	rowsUAfter, _ := svc.AdminListClientIPs(ib.Id, "u@test")
	if len(rowsUAfter) != 0 {
		t.Fatalf("expected expired row pruned, got %+v", rowsUAfter)
	}
}

func TestSmartDnsCoreConfigAndXrayIntegration(t *testing.T) {
	newInboundDB(t)
	db := database.GetDB()

	ib := &model.Inbound{
		UserId:   1,
		Enable:   true,
		Port:     15302,
		Protocol: model.SMARTDNS,
		Tag:      "inbound-sd-xray",
		Settings: `{"dohDomain":"dns.myhost.example","outboundTag":"wg-out","bypassDomains":["*.ir"],"clients":[{"id":"alice@test","email":"alice@test","enable":true,"subId":"sub-a"}]}`,
	}
	if err := db.Create(ib).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.DnsClientIP{
		InboundId:  ib.Id,
		Email:      "alice@test",
		IP:         "198.51.100.77",
		Source:     "sub",
		CreatedAt:  time.Now().UnixMilli(),
		LastSeenAt: time.Now().UnixMilli(),
	}).Error; err != nil {
		t.Fatal(err)
	}

	// 1. CoreConfig INI render -> validate -> parse round-trip.
	svc := &SmartDnsService{}
	st, err := svc.parseSettings(ib)
	if err != nil {
		t.Fatal(err)
	}
	rendered := renderSmartDnsConfigFile(ib, st)
	if err := validateSmartDnsConfigFile(rendered); err != nil {
		t.Fatalf("validateSmartDnsConfigFile failed: %v\n%s", err, rendered)
	}
	if err := validateSmartDnsConfigFile("[settings]\nupstream = bad:host:port\n"); err == nil {
		t.Fatal("expected invalid upstream in INI to fail validation")
	}

	// 2. Xray routing rule injection + speedlimit sidecar IP map.
	sdMap := BuildSmartDnsEmailToIPMap()
	if len(sdMap["alice@test"]) != 1 || sdMap["alice@test"][0] != "198.51.100.77" {
		t.Fatalf("BuildSmartDnsEmailToIPMap = %v, want [198.51.100.77]", sdMap)
	}

	cfg := &xray.Config{
		OutboundConfigs: json_util.RawMessage(`[{"tag":"direct","protocol":"freedom"},{"tag":"wg-out","protocol":"freedom"},{"tag":"blocked","protocol":"blackhole"}]`),
		RouterConfig:    json_util.RawMessage(`{"domainStrategy":"AsIs","rules":[{"type":"field","user":["alice@test"],"outboundTag":"wg-out"}]}`),
	}
	xs := &XrayService{}
	xs.translateVpnRoutingRules(cfg)
	xs.applySmartDnsRoutingRules(cfg)

	var routerObj map[string]any
	if err := json.Unmarshal(cfg.RouterConfig, &routerObj); err != nil {
		t.Fatal(err)
	}
	rawRules, _ := routerObj["rules"].([]any)
	if len(rawRules) < 3 {
		t.Fatalf("expected SmartDNS local bypass + source + fallback rules, got %v", rawRules)
	}

	// Verify Trust-header IP extraction behind loopback/private reverse proxy vs WAN.
	reqProxy := httptest.NewRequest(http.MethodPost, "/sub/abc/dns/register", nil)
	reqProxy.RemoteAddr = "172.18.0.5:41234"
	reqProxy.Header.Set("X-Real-IP", "198.51.100.88")
	if got := ExtractTrustedClientIP(reqProxy); got != "198.51.100.88" {
		t.Fatalf("ExtractTrustedClientIP behind proxy = %q, want 198.51.100.88", got)
	}
	reqDirect := httptest.NewRequest(http.MethodPost, "/sub/abc/dns/register", nil)
	reqDirect.RemoteAddr = "203.0.113.55:41234"
	reqDirect.Header.Set("X-Forwarded-For", "1.2.3.4")
	if got := ExtractTrustedClientIP(reqDirect); got != "203.0.113.55" {
		t.Fatalf("ExtractTrustedClientIP direct WAN spoof = %q, want 203.0.113.55", got)
	}
}

func TestSmartDnsPureEngineDefaultsPortsAndConfig(t *testing.T) {
	// 1. DefaultSettingsFor(model.SMARTDNS) matches uiSettingsBlobs and unmarshals into smartDnsSettings.
	defJSON, err := DefaultSettingsFor(model.SMARTDNS)
	if err != nil {
		t.Fatalf("DefaultSettingsFor(smartdns): %v", err)
	}
	want := decodeSettingsMap(t, uiSettingsBlobs[model.SMARTDNS])
	got := decodeSettingsMap(t, defJSON)
	for _, problem := range settingsDiff(want, got) {
		t.Error(problem)
	}
	var parsed smartDnsSettings
	if err := json.Unmarshal([]byte(defJSON), &parsed); err != nil {
		t.Fatalf("unmarshal defaults into smartDnsSettings: %v", err)
	}
	if !parsed.dnsOn() || !parsed.dotOn() || parsed.DotPort != 853 || !parsed.dohOn() || parsed.DohPort != 8053 {
		t.Fatalf("unexpected listener defaults: dns=%v dot=%v:%d doh=%v:%d", parsed.dnsOn(), parsed.dotOn(), parsed.DotPort, parsed.dohOn(), parsed.DohPort)
	}
	if parsed.Upstream != "1.1.1.1:53,8.8.8.8:53" || !slices.Equal(parsed.Presets, []string{"ai"}) || !slices.Equal(parsed.effectiveProxyPorts(), []int{80, 443}) || parsed.effectiveTtlHours() != 24 || !parsed.autoRegDohOn() {
		t.Fatalf("unexpected SmartDNS defaults: %+v", parsed)
	}

	// 2. inboundPortClaims claims DNS UDP/TCP, DoT TCP, and DoH TCP.
	claims := inboundPortClaims(&model.Inbound{
		Listen:   "62.60.132.130",
		Port:     53,
		Protocol: model.SMARTDNS,
		Settings: defJSON,
	})
	wantClaims := map[string]bool{"53/udp": true, "53/tcp": true, "853/tcp": true, "8053/tcp": true}
	for _, c := range claims {
		key := strconv.Itoa(c.port) + "/" + c.network
		delete(wantClaims, key)
	}
	if len(wantClaims) != 0 {
		t.Fatalf("inboundPortClaims missed ports %v (got %+v)", wantClaims, claims)
	}

	// 3. INI config render -> validate -> parse round-trip (+ invalid upstream error).
	ibCfg := &model.Inbound{
		Id:       7,
		Listen:   "127.0.0.1",
		Port:     5353,
		Protocol: model.SMARTDNS,
		Tag:      "inbound-sd-pure",
	}
	rendered := renderSmartDnsConfigFile(ibCfg, &smartDnsSettings{
		DohDomain:   "dns.pure.example",
		Upstream:    "1.1.1.1:53",
		OutboundTag: "wg-out",
		Presets:     []string{"ai", "dev"},
		Domains:     []string{"custom.example"},
		BypassDomains: []string{"*.ir"},
	})
	if err := validateSmartDnsConfigFile(rendered); err != nil {
		t.Fatalf("validateSmartDnsConfigFile: %v", err)
	}
	roundTrip, err := parseSmartDnsConfigText(rendered, &smartDnsSettings{})
	if err != nil {
		t.Fatalf("parseSmartDnsConfigText: %v", err)
	}
	if roundTrip.DohDomain != "dns.pure.example" || roundTrip.OutboundTag != "wg-out" || !slices.Equal(roundTrip.Presets, []string{"ai", "dev"}) || !slices.Equal(roundTrip.Domains, []string{"custom.example"}) || !slices.Equal(roundTrip.BypassDomains, []string{"*.ir"}) {
		t.Fatalf("INI round-trip mismatch: %+v", roundTrip)
	}
	if err := validateSmartDnsConfigFile("[settings]\nupstream = bad:host:port\n"); err == nil {
		t.Fatal("expected invalid upstream in INI to fail validation")
	}

	// 4. ExtractTrustedClientIP honors reverse proxy headers only from loopback/private peers.
	reqProxy := httptest.NewRequest(http.MethodPost, "/sub/abc/dns/register", nil)
	reqProxy.RemoteAddr = "172.18.0.5:41234"
	reqProxy.Header.Set("X-Real-IP", "198.51.100.88")
	if got := ExtractTrustedClientIP(reqProxy); got != "198.51.100.88" {
		t.Fatalf("ExtractTrustedClientIP proxy = %q, want 198.51.100.88", got)
	}
	reqDirect := httptest.NewRequest(http.MethodPost, "/sub/abc/dns/register", nil)
	reqDirect.RemoteAddr = "203.0.113.9:55555"
	reqDirect.Header.Set("X-Forwarded-For", "1.2.3.4")
	if got := ExtractTrustedClientIP(reqDirect); got != "203.0.113.9" {
		t.Fatalf("ExtractTrustedClientIP WAN spoof = %q, want 203.0.113.9", got)
	}

	// 5. Live plain DNS UDP + DoH handler via newSmartDnsManager() without SQLite.
	pcUp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock upstream: %v", err)
	}
	upstreamAddr := pcUp.LocalAddr().String()
	upSrv := &dns.Server{
		PacketConn: pcUp,
		Net:        "udp",
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			resp := new(dns.Msg)
			resp.SetReply(r)
			if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4(93, 184, 216, 34),
				})
			}
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = upSrv.ActivateAndServe() }()
	defer upSrv.Shutdown()

	dnsPort := freeTestPort(t)
	dohPort := freeTestPort(t)
	dotDisable := false
	dnsOn := true
	dohOn := true
	autoReg := false
	st := &smartDnsSettings{
		DnsEnable:       &dnsOn,
		DotEnable:       &dotDisable,
		DohEnable:       &dohOn,
		DohPort:         dohPort,
		DohTls:          false,
		ReplyIP:         "62.60.132.130",
		Upstream:        upstreamAddr,
		Presets:         []string{"ai"},
		Domains:         []string{"custom.example"},
		BypassDomains:   []string{"*.ir"},
		AllowPublicDns:  false,
		AutoRegisterDoh: &autoReg,
	}
	m := newSmartDnsManager()
	inst := m.startInstance(&model.Inbound{
		Id:       7,
		Listen:   "127.0.0.1",
		Port:     dnsPort,
		Protocol: model.SMARTDNS,
		Tag:      "inbound-sd-pure",
	}, st)
	defer inst.stop()
	if len(inst.bindWarnings) > 0 || len(inst.dnsServers) == 0 || len(inst.httpServers) == 0 {
		t.Fatalf("expected live DNS+DoH listeners, warnings=%v dns=%d http=%d", inst.bindWarnings, len(inst.dnsServers), len(inst.httpServers))
	}

	udpClient := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
	dnsAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(dnsPort))

	q := new(dns.Msg)
	q.SetQuestion("chatgpt.com.", dns.TypeA)
	r, _, err := udpClient.Exchange(q, dnsAddr)
	if err != nil {
		t.Fatalf("UDP query before auth: %v", err)
	}
	if r.Rcode != dns.RcodeRefused {
		t.Fatalf("unauthorized UDP query Rcode = %d, want REFUSED (%d)", r.Rcode, dns.RcodeRefused)
	}

	m.mu.Lock()
	m.ipToAuth["127.0.0.1"] = smartDnsIPAuth{InboundId: 7, Email: "alice@test"}
	m.subToAuth["sub-alice-1"] = []smartDnsSubAuth{{InboundId: 7, Email: "alice@test", SubID: "sub-alice-1", AutoReg: false}}
	m.mu.Unlock()

	r, _, err = udpClient.Exchange(q, dnsAddr)
	if err != nil || r.Rcode != dns.RcodeSuccess || len(r.Answer) == 0 {
		t.Fatalf("authorized UDP A query failed: r=%+v err=%v", r, err)
	}
	if gotIP := r.Answer[0].(*dns.A).A.String(); gotIP != "62.60.132.130" {
		t.Fatalf("UDP A answer = %q, want 62.60.132.130", gotIP)
	}

	q6 := new(dns.Msg)
	q6.SetQuestion("chatgpt.com.", dns.TypeAAAA)
	r6, _, err := udpClient.Exchange(q6, dnsAddr)
	if err != nil || r6.Rcode != dns.RcodeSuccess || len(r6.Answer) != 0 {
		t.Fatalf("UDP AAAA intercept got r=%+v err=%v, want NOERROR empty", r6, err)
	}

	qb := new(dns.Msg)
	qb.SetQuestion("bank.ir.", dns.TypeA)
	rb, _, err := udpClient.Exchange(qb, dnsAddr)
	if err != nil || len(rb.Answer) == 0 || rb.Answer[0].(*dns.A).A.String() != "93.184.216.34" {
		t.Fatalf("UDP bypass query got rb=%+v err=%v, want 93.184.216.34", rb, err)
	}

	qDoh := new(dns.Msg)
	qDoh.SetQuestion("custom.example.", dns.TypeA)
	wire, err := qDoh.Pack()
	if err != nil {
		t.Fatal(err)
	}
	respHTTP, err := http.Post("http://127.0.0.1:"+strconv.Itoa(dohPort)+"/dns-query/sub-alice-1", "application/dns-message", bytes.NewReader(wire))
	if err != nil {
		t.Fatalf("DoH POST failed: %v", err)
	}
	defer respHTTP.Body.Close()
	if respHTTP.StatusCode != http.StatusOK || !strings.Contains(respHTTP.Header.Get("Content-Type"), "application/dns-message") {
		t.Fatalf("DoH status=%d content-type=%q", respHTTP.StatusCode, respHTTP.Header.Get("Content-Type"))
	}
	respWire, _ := io.ReadAll(respHTTP.Body)
	var dohMsg dns.Msg
	if err := dohMsg.Unpack(respWire); err != nil || len(dohMsg.Answer) == 0 || dohMsg.Answer[0].(*dns.A).A.String() != "62.60.132.130" {
		t.Fatalf("DoH response answer=%+v err=%v", dohMsg.Answer, err)
	}
}

func TestSmartDnsNatPreroutingBypass(t *testing.T) {
	origHas := icmpHasIptables
	origRun := icmpRunIptables
	origState := smartDnsNatBypassState.Load()
	defer func() {
		icmpHasIptables = origHas
		icmpRunIptables = origRun
		smartDnsNatBypassState.Store(origState)
	}()

	icmpHasIptables = func() bool { return true }

	t.Run("docker DNAT host gets mark 0x1 ACCEPT inserted first and self-heals order", func(t *testing.T) {
		natChains := map[string][]string{
			"PREROUTING": {
				"-P PREROUTING ACCEPT",
				"-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER",
			},
		}
		filterChains := map[string][]string{}
		icmpRunIptables = func(args ...string) (string, error) {
			if len(args) >= 2 && args[0] == "-t" && args[1] == "nat" {
				return fakeIptablesRunner(natChains)(args[2:]...)
			}
			return fakeIptablesRunner(filterChains)(args...)
		}

		ensureSmartDnsNatBypass(true)
		pr := natChains["PREROUTING"]
		if len(pr) != 3 || pr[1] != "-A PREROUTING -m mark --mark 0x1/0x1 -j ACCEPT" {
			t.Fatalf("expected mark bypass rule before DOCKER, got: %v", pr)
		}

		// Re-running is idempotent.
		ensureSmartDnsNatBypass(true)
		if len(natChains["PREROUTING"]) != 3 {
			t.Fatalf("expected idempotent NAT PREROUTING, got duplicates: %v", natChains["PREROUTING"])
		}

		// Simulate Docker inserting a rule above our bypass rule; re-sync moves bypass back to position 1.
		natChains["PREROUTING"] = []string{
			"-P PREROUTING ACCEPT",
			"-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER",
			"-A PREROUTING -m mark --mark 0x1/0x1 -j ACCEPT",
		}
		ensureSmartDnsNatBypass(true)
		pr = natChains["PREROUTING"]
		if len(pr) != 3 || pr[1] != "-A PREROUTING -m mark --mark 0x1/0x1 -j ACCEPT" {
			t.Fatalf("expected bypass rule repositioned before DOCKER, got: %v", pr)
		}

		ensureSmartDnsNatBypass(false)
		if len(natChains["PREROUTING"]) != 2 {
			t.Fatalf("expected bypass rule cleaned up when inactive, got: %v", natChains["PREROUTING"])
		}
	})

	t.Run("host without DNAT or DOCKER in nat PREROUTING stays untouched", func(t *testing.T) {
		natChains := map[string][]string{
			"PREROUTING": {
				"-P PREROUTING ACCEPT",
			},
		}
		icmpRunIptables = func(args ...string) (string, error) {
			if len(args) >= 2 && args[0] == "-t" && args[1] == "nat" {
				return fakeIptablesRunner(natChains)(args[2:]...)
			}
			return fakeIptablesRunner(map[string][]string{})(args...)
		}

		ensureSmartDnsNatBypass(true)
		if len(natChains["PREROUTING"]) != 1 {
			t.Fatalf("expected plain NAT PREROUTING untouched, got: %v", natChains["PREROUTING"])
		}
	})
}

func freeTestPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}
