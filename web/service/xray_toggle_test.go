package service

import (
	"encoding/json"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestFilterDisabledXrayConfig_RulesAndOutbounds(t *testing.T) {
	rawOutbounds := `[
		{"tag": "direct", "protocol": "freedom"},
		{"tag": "eu-proxy", "protocol": "vless", "enabled": true},
		{"tag": "us-proxy", "protocol": "vless", "enabled": false},
		{"tag": "chained-proxy", "protocol": "vless", "streamSettings": {"sockopt": {"dialerProxy": "us-proxy"}}},
		{"tag": "blocked", "protocol": "blackhole"}
	]`
	rawRouter := `{
		"domainStrategy": "AsIs",
		"rules": [
			{"type": "field", "inboundTag": ["api"], "outboundTag": "api", "enabled": false},
			{"type": "field", "domain": ["geosite:ir"], "outboundTag": "direct", "enabled": false},
			{"type": "field", "domain": ["example.com"], "outboundTag": "eu-proxy", "enabled": true},
			{"type": "field", "domain": ["openai.com"], "outboundTag": "us-proxy"},
			{"type": "field", "domain": ["chained.test"], "outboundTag": "chained-proxy"},
			{"type": "field", "ip": ["geoip:private"], "outboundTag": "blocked"}
		],
		"balancers": [
			{"tag": "bal1", "selector": ["eu-proxy", "us-proxy"], "fallbackTag": "us-proxy"}
		]
	}`

	cfg := &xray.Config{
		OutboundConfigs: json_util.RawMessage(rawOutbounds),
		RouterConfig:    json_util.RawMessage(rawRouter),
	}

	preDisabled := collectDisabledOutboundTags(cfg)
	if !preDisabled["us-proxy"] || preDisabled["eu-proxy"] {
		t.Fatalf("unexpected preDisabled tags: %v", preDisabled)
	}

	filterDisabledXrayConfig(cfg, preDisabled)

	var outbounds []map[string]any
	if err := json.Unmarshal(cfg.OutboundConfigs, &outbounds); err != nil {
		t.Fatalf("unmarshal outbounds: %v", err)
	}
	gotObs := make([]string, 0, len(outbounds))
	for _, ob := range outbounds {
		if _, has := ob["enabled"]; has {
			t.Errorf("outbound %v still has panel-only 'enabled' key", ob["tag"])
		}
		gotObs = append(gotObs, ob["tag"].(string))
	}
	wantObs := []string{"direct", "eu-proxy", "blocked"}
	if len(gotObs) != len(wantObs) {
		t.Fatalf("outbounds = %v, want %v", gotObs, wantObs)
	}
	for i := range wantObs {
		if gotObs[i] != wantObs[i] {
			t.Errorf("outbounds[%d] = %q, want %q", i, gotObs[i], wantObs[i])
		}
	}

	var router map[string]any
	if err := json.Unmarshal(cfg.RouterConfig, &router); err != nil {
		t.Fatalf("unmarshal router: %v", err)
	}
	rules := router["rules"].([]any)
	// Expected remaining rules: api (protected), eu-proxy, blocked (3 rules total)
	if len(rules) != 3 {
		t.Fatalf("rules count = %d, want 3; rules=%v", len(rules), rules)
	}
	wantRuleTargets := []string{"api", "eu-proxy", "blocked"}
	for i, item := range rules {
		m := item.(map[string]any)
		if _, has := m["enabled"]; has {
			t.Errorf("rule[%d] still has panel-only 'enabled' key", i)
		}
		if got := m["outboundTag"].(string); got != wantRuleTargets[i] {
			t.Errorf("rule[%d].outboundTag = %q, want %q", i, got, wantRuleTargets[i])
		}
	}

	balancers := router["balancers"].([]any)
	bal := balancers[0].(map[string]any)
	if _, has := bal["fallbackTag"]; has {
		t.Errorf("expected fallbackTag pointing to disabled outbound to be cleared, got %v", bal["fallbackTag"])
	}
}

func TestFilterDisabledXrayConfig_AllOutboundsDisabledFallback(t *testing.T) {
	cfg := &xray.Config{
		OutboundConfigs: json_util.RawMessage(`[{"tag":"only","protocol":"freedom","enabled":false}]`),
	}
	filterDisabledXrayConfig(cfg, nil)

	var outbounds []map[string]any
	if err := json.Unmarshal(cfg.OutboundConfigs, &outbounds); err != nil {
		t.Fatalf("unmarshal outbounds: %v", err)
	}
	if len(outbounds) != 1 || outbounds[0]["tag"] != "blocked" || outbounds[0]["protocol"] != "blackhole" {
		t.Fatalf("expected fallback blackhole outbound, got %v", outbounds)
	}
}

func TestIcmpOnlyRoutingRule_StripAndPlanPriority(t *testing.T) {
	if !isIcmpApplicableRule(map[string]any{"network": "ICMP"}) {
		t.Fatal("expected ICMP rule to be ICMP-applicable")
	}
	if !isIcmpApplicableRule(map[string]any{"network": " icmp "}) {
		t.Fatal("expected trimmed lowercase icmp rule to be ICMP-applicable")
	}
	for _, non := range []string{"tcp", "UDP", "tcp,udp"} {
		if isIcmpApplicableRule(map[string]any{"network": non}) {
			t.Fatalf("expected %q rule NOT to be ICMP-applicable", non)
		}
	}

	routerJSON := `{
		"rules": [
			{"type": "field", "network": "ICMP", "outboundTag": "direct"},
			{"type": "field", "inboundTag": ["wg-1"], "outboundTag": "xray-proxy"}
		]
	}`
	outboundsJSON := `[
		{"tag": "direct", "protocol": "freedom"},
		{"tag": "xray-proxy", "protocol": "vless"}
	]`

	// 1. Xray config must strip the ICMP-only rule.
	cfg := &xray.Config{
		OutboundConfigs: json_util.RawMessage(outboundsJSON),
		RouterConfig:    json_util.RawMessage(routerJSON),
	}
	filterDisabledXrayConfig(cfg, nil)
	var router map[string]any
	if err := json.Unmarshal(cfg.RouterConfig, &router); err != nil {
		t.Fatalf("unmarshal filtered router: %v", err)
	}
	rules := router["rules"].([]any)
	if len(rules) != 1 || rules[0].(map[string]any)["outboundTag"] != "xray-proxy" {
		t.Fatalf("expected only xray-proxy rule left for Xray, got %v", rules)
	}

	// 2. ICMP planner must honor the higher-priority ICMP rule (direct).
	plan := buildVpnIcmpPlan(
		[]vpnNet{{tag: "wg-1", subnets: []string{"10.7.2.0/24"}}},
		[]byte(routerJSON),
		[]byte(outboundsJSON),
		nil,
		nil,
	)
	if !plan.directNat {
		t.Fatalf("expected higher-priority ICMP rule to route to direct (directNat=true), got %+v", plan)
	}
}

func TestCollectTestableOutboundsAndProxyOptions_SkipDisabled(t *testing.T) {
	allObs := `[
		{"tag": "direct", "protocol": "freedom"},
		{"tag": "eu-on", "protocol": "vless", "enabled": true},
		{"tag": "us-off", "protocol": "vless", "enabled": false},
		{"tag": "blocked", "protocol": "blackhole"}
	]`

	targets, err := collectTestableOutbounds(allObs)
	if err != nil {
		t.Fatalf("collectTestableOutbounds error: %v", err)
	}
	if len(targets) != 2 || targets[0].tag != "direct" || targets[1].tag != "eu-on" {
		t.Fatalf("unexpected testable outbounds: %+v", targets)
	}

	tpl := `{"outbounds":` + allObs + `}`
	opts := extractProxyOutboundOptions(tpl,
		[]SshOutboundConfig{{Tag: "us-off"}, {Tag: "ssh-ok"}},
		[]VpnOutboundConfig{{Tag: "vpn-ok", Kind: "wireguard", Enable: true}},
	)
	got := make(map[string]bool, len(opts))
	for _, o := range opts {
		got[o.Tag] = true
	}
	if got["us-off"] {
		t.Errorf("disabled outbound us-off must not appear in proxy options: %+v", opts)
	}
	if !got["eu-on"] || !got["ssh-ok"] || !got["vpn-ok"] {
		t.Errorf("expected eu-on, ssh-ok, vpn-ok in proxy options, got %+v", opts)
	}

	if _, _, ok := resolveOutboundForTag(tpl, "us-off", nil, nil); ok {
		t.Errorf("resolveOutboundForTag should return false for disabled outbound")
	}
	if _, _, ok := resolveOutboundForTag(tpl, "eu-on", nil, nil); !ok {
		t.Errorf("resolveOutboundForTag should return true for enabled outbound")
	}
}

func TestTemplateOutboundEnabledStates(t *testing.T) {
	tpl := `{
		"outbounds": [
			{"tag": "direct", "protocol": "freedom"},
			{"tag": "wg-on", "protocol": "freedom", "enabled": true},
			{"tag": "wg-off", "protocol": "freedom", "enabled": false}
		]
	}`
	states := templateOutboundEnabledStates(tpl)
	if !states["direct"] {
		t.Errorf("expected direct (omitted enabled) to default to true")
	}
	if !states["wg-on"] {
		t.Errorf("expected wg-on to be true")
	}
	if val, ok := states["wg-off"]; !ok || val {
		t.Errorf("expected wg-off to be present and false, got ok=%v val=%v", ok, val)
	}
}
