package service

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestOutboundHealthMonitor_ThresholdCooldownRecoveryAndSkip(t *testing.T) {
	origTest := outboundHealthTestFn
	origNotify := outboundHealthNotifyFn
	origNow := outboundHealthNowFn
	defer func() {
		outboundHealthTestFn = origTest
		outboundHealthNotifyFn = origNotify
		outboundHealthNowFn = origNow
	}()

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	outboundHealthNowFn = func() time.Time { return now }

	var alerts []string
	outboundHealthNotifyFn = func(msg string) {
		alerts = append(alerts, msg)
	}

	m := &outboundHealthMonitorState{records: make(map[string]*OutboundHealthRecord)}
	cfg := outboundHealthConfig{
		enable:         true,
		interval:       10,
		failThreshold:  2,
		notifyRecovery: true,
		cooldown:       60,
		testURL:        "https://www.google.com/generate_204",
		excludeTags:    parseExcludedOutboundTags(" skip-me , OTHER "),
		serverName:     "eu-node-1",
	}

	outbounds := []map[string]any{
		{"tag": "direct", "protocol": "freedom"},
		{"tag": "blocked", "protocol": "blackhole"},
		{"tag": "dns-out", "protocol": "dns"},
		{"tag": "off-node", "protocol": "vless", "enabled": false},
		{"tag": "skip-me", "protocol": "vless"},
		{"tag": "other", "protocol": "vmess"},
		{"tag": "de-node", "protocol": "vless"},
	}

	var testedTags []string
	nextResult := &TestOutboundResult{Success: false, Error: "dial timeout"}
	var nextErr error
	outboundHealthTestFn = func(obJSON, testURL, allOutboundsJSON string) (*TestOutboundResult, error) {
		testedTags = append(testedTags, obJSON)
		return nextResult, nextErr
	}

	// 1st failure: only de-node should be tested; status=degraded, no alert yet.
	m.runWithOutbounds(cfg, outbounds, now)
	if len(testedTags) != 1 || !strings.Contains(testedTags[0], "de-node") {
		t.Fatalf("expected only de-node tested, got %v", testedTags)
	}
	if len(alerts) != 0 {
		t.Fatalf("expected 0 alerts on 1st failure, got %v", alerts)
	}
	if rec := m.records["de-node"]; rec == nil || rec.Status != "degraded" || rec.ConsecutiveFails != 1 {
		t.Fatalf("unexpected record after 1st failure: %+v", rec)
	}

	// Busy semaphore error must NOT increment failures or trigger alerts.
	nextResult = &TestOutboundResult{Success: false, Error: "Another outbound test is already running, please wait"}
	now = now.Add(5 * time.Minute)
	m.runWithOutbounds(cfg, outbounds, now)
	if len(alerts) != 0 || m.records["de-node"].ConsecutiveFails != 1 {
		t.Fatalf("busy semaphore should be ignored: fails=%d alerts=%d", m.records["de-node"].ConsecutiveFails, len(alerts))
	}

	// 2nd real failure: crosses threshold -> status=down, 1 alert.
	nextResult = nil
	nextErr = errors.New("connection refused")
	now = now.Add(10 * time.Minute)
	m.runWithOutbounds(cfg, outbounds, now)
	if len(alerts) != 1 || !strings.Contains(alerts[0], "Outbound Down") || !strings.Contains(alerts[0], "de-node") || !strings.Contains(alerts[0], "eu-node-1") {
		t.Fatalf("expected 1 down alert for de-node, got %v", alerts)
	}
	if rec := m.records["de-node"]; rec.Status != "down" || !rec.Alerted || rec.ConsecutiveFails != 2 {
		t.Fatalf("unexpected record after 2nd failure: %+v", rec)
	}

	// 3rd failure within cooldown (30m < 60m): no duplicate alert.
	now = now.Add(30 * time.Minute)
	m.runWithOutbounds(cfg, outbounds, now)
	if len(alerts) != 1 {
		t.Fatalf("expected cooldown suppression, got %d alerts", len(alerts))
	}

	// 4th failure after cooldown (60m elapsed): repeat alert fires.
	now = now.Add(31 * time.Minute)
	m.runWithOutbounds(cfg, outbounds, now)
	if len(alerts) != 2 {
		t.Fatalf("expected repeat alert after cooldown, got %d alerts", len(alerts))
	}

	// Recovery: notifyRecovery=true -> 1 recovery alert and reset state.
	nextResult = &TestOutboundResult{Success: true, Delay: 142, StatusCode: 204}
	nextErr = nil
	now = now.Add(10 * time.Minute)
	m.runWithOutbounds(cfg, outbounds, now)
	if len(alerts) != 3 || !strings.Contains(alerts[2], "Outbound Recovered") || !strings.Contains(alerts[2], "142ms") {
		t.Fatalf("expected recovery alert, got %v", alerts)
	}
	if rec := m.records["de-node"]; rec.Status != "ok" || rec.Alerted || rec.ConsecutiveFails != 0 || rec.DelayMs != 142 {
		t.Fatalf("unexpected record after recovery: %+v", rec)
	}
}

func TestOutboundHealthMonitor_CooldownZeroAlertsOnce(t *testing.T) {
	m := &outboundHealthMonitorState{records: make(map[string]*OutboundHealthRecord)}
	cfg := outboundHealthConfig{
		failThreshold: 1,
		cooldown:      0,
	}
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	if msg := m.applyResult(cfg, "node-a", "vless", &TestOutboundResult{Success: false, Error: "timeout"}, nil, t0); msg == "" {
		t.Fatal("expected initial alert")
	}
	if msg := m.applyResult(cfg, "node-a", "vless", &TestOutboundResult{Success: false, Error: "timeout"}, nil, t0.Add(24*time.Hour)); msg != "" {
		t.Fatalf("expected no repeat alert when cooldown=0, got %q", msg)
	}
}
