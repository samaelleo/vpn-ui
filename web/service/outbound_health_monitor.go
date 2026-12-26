package service

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"
)

// OutboundHealthRecord stores the latest scheduled Real Delay check state for one outbound.
type OutboundHealthRecord struct {
	Tag              string `json:"tag"`
	Protocol         string `json:"protocol"`
	Status           string `json:"status"` // "ok" | "degraded" | "down"
	DelayMs          int64  `json:"delayMs"`
	LastError        string `json:"lastError"`
	ConsecutiveFails int    `json:"consecutiveFails"`
	Alerted          bool   `json:"alerted"`
	LastCheckedAt    int64  `json:"lastCheckedAt"` // unix ms
	LastAlertAt      int64  `json:"lastAlertAt"`   // unix ms
}

// OutboundHealthSnapshot is the API payload returned to Panel Settings.
type OutboundHealthSnapshot struct {
	Running   bool                   `json:"running"`
	LastRunAt int64                  `json:"lastRunAt"` // unix ms
	NextRunAt int64                  `json:"nextRunAt"` // unix ms
	Records   []OutboundHealthRecord `json:"records"`
}

type outboundHealthMonitorState struct {
	mu        sync.Mutex
	running   atomic.Bool
	lastRunAt time.Time
	records   map[string]*OutboundHealthRecord
}

var outboundHealthMonitor = &outboundHealthMonitorState{
	records: make(map[string]*OutboundHealthRecord),
}

// Package-level hooks for unit tests.
var (
	outboundHealthTestFn = func(outboundJSON, testURL, allOutboundsJSON string) (*TestOutboundResult, error) {
		var svc OutboundService
		return svc.TestOutbound(outboundJSON, testURL, allOutboundsJSON)
	}
	outboundHealthNotifyFn = func(msg string) {
		var settingSvc SettingService
		enabled, err := settingSvc.GetTgbotEnabled()
		if err != nil || !enabled {
			return
		}
		var tgbot Tgbot
		tgbot.SendMsgToTgbotAdmins(msg)
	}
	outboundHealthNowFn = time.Now
)

type outboundHealthConfig struct {
	enable         bool
	interval       int
	failThreshold  int
	notifyRecovery bool
	cooldown       int
	testURL        string
	excludeTags    map[string]bool
	serverName     string
}

func parseExcludedOutboundTags(raw string) map[string]bool {
	out := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		tag := strings.ToLower(strings.TrimSpace(part))
		if tag != "" {
			out[tag] = true
		}
	}
	return out
}

func isOutboundHealthEligible(ob map[string]any, excluded map[string]bool) (tag, protocol string, ok bool) {
	if ob == nil {
		return "", "", false
	}
	if !isTemplateItemEnabled(ob) {
		return "", "", false
	}
	tag, _ = ob["tag"].(string)
	tag = strings.TrimSpace(tag)
	protocol, _ = ob["protocol"].(string)
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	if tag == "" {
		return "", "", false
	}
	if protocol == "blackhole" || protocol == "dns" {
		return "", "", false
	}
	lowerTag := strings.ToLower(tag)
	if lowerTag == "direct" || lowerTag == "blocked" || excluded[lowerTag] {
		return "", "", false
	}
	return tag, protocol, true
}

func loadOutboundHealthConfig() outboundHealthConfig {
	var s SettingService
	enable, _ := s.GetOutboundHealthEnable()
	interval, err := s.GetOutboundHealthInterval()
	if err != nil || interval < 1 {
		interval = 10
	}
	threshold, err := s.GetOutboundHealthFailThreshold()
	if err != nil || threshold < 1 {
		threshold = 2
	}
	notifyRecovery, err := s.GetOutboundHealthNotifyRecovery()
	if err != nil {
		notifyRecovery = true
	}
	cooldown, err := s.GetOutboundHealthCooldown()
	if err != nil || cooldown < 0 {
		cooldown = 60
	}
	testURL, _ := s.GetOutboundHealthTestUrl()
	testURL = strings.TrimSpace(testURL)
	if testURL == "" {
		if defURL, err := s.GetXrayOutboundTestUrl(); err == nil && strings.TrimSpace(defURL) != "" {
			testURL = strings.TrimSpace(defURL)
		} else {
			testURL = "https://www.google.com/generate_204"
		}
	}
	excludeRaw, _ := s.GetOutboundHealthExcludeTags()
	serverName, _ := s.GetServerName()
	return outboundHealthConfig{
		enable:         enable,
		interval:       interval,
		failThreshold:  threshold,
		notifyRecovery: notifyRecovery,
		cooldown:       cooldown,
		testURL:        testURL,
		excludeTags:    parseExcludedOutboundTags(excludeRaw),
		serverName:     strings.TrimSpace(serverName),
	}
}

func formatOutboundDownAlert(serverName, tag, protocol string, fails int, errMsg string) string {
	header := "🚨 <b>Outbound Down</b>"
	if serverName != "" {
		header += " [" + serverName + "]"
	}
	if errMsg == "" {
		errMsg = "Real delay test failed"
	}
	return fmt.Sprintf("%s\n• Tag: <code>%s</code>\n• Protocol: <code>%s</code>\n• Consecutive Fails: <b>%d</b>\n• Error: <code>%s</code>",
		header, tag, protocol, fails, errMsg)
}

func formatOutboundRecoveryAlert(serverName, tag, protocol string, delayMs int64) string {
	header := "✅ <b>Outbound Recovered</b>"
	if serverName != "" {
		header += " [" + serverName + "]"
	}
	return fmt.Sprintf("%s\n• Tag: <code>%s</code>\n• Protocol: <code>%s</code>\n• Delay: <b>%dms</b>",
		header, tag, protocol, delayMs)
}

func (m *outboundHealthMonitorState) applyResult(cfg outboundHealthConfig, tag, protocol string, res *TestOutboundResult, err error, now time.Time) (alertMsg string) {
	errMsg := ""
	if err != nil {
		errMsg = err.Error()
	} else if res != nil && !res.Success {
		errMsg = res.Error
	}
	// Do not penalize an outbound when the shared test semaphore is busy.
	if strings.Contains(strings.ToLower(errMsg), "already running") {
		return ""
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	rec, exists := m.records[tag]
	if !exists {
		rec = &OutboundHealthRecord{
			Tag:      tag,
			Protocol: protocol,
		}
		m.records[tag] = rec
	}
	rec.Protocol = protocol
	rec.LastCheckedAt = now.UnixMilli()

	if err == nil && res != nil && res.Success {
		wasAlerted := rec.Alerted
		rec.Status = "ok"
		rec.DelayMs = res.Delay
		rec.LastError = ""
		rec.ConsecutiveFails = 0
		rec.Alerted = false
		if wasAlerted && cfg.notifyRecovery {
			return formatOutboundRecoveryAlert(cfg.serverName, tag, protocol, res.Delay)
		}
		return ""
	}

	if errMsg == "" {
		errMsg = "Real delay test failed"
	}
	rec.ConsecutiveFails++
	rec.LastError = errMsg
	rec.DelayMs = 0

	if rec.ConsecutiveFails < cfg.failThreshold {
		rec.Status = "degraded"
		return ""
	}

	rec.Status = "down"
	shouldAlert := !rec.Alerted
	if !shouldAlert && cfg.cooldown > 0 {
		lastAlert := time.UnixMilli(rec.LastAlertAt)
		if now.Sub(lastAlert) >= time.Duration(cfg.cooldown)*time.Minute {
			shouldAlert = true
		}
	}
	if shouldAlert {
		rec.Alerted = true
		rec.LastAlertAt = now.UnixMilli()
		return formatOutboundDownAlert(cfg.serverName, tag, protocol, rec.ConsecutiveFails, errMsg)
	}
	return ""
}

func (m *outboundHealthMonitorState) runWithOutbounds(cfg outboundHealthConfig, rawOutbounds []map[string]any, now time.Time) {
	allOutboundsJSON, err := json.Marshal(rawOutbounds)
	if err != nil {
		logger.Warning("outbound health monitor: marshal all outbounds failed:", err)
		return
	}

	seenTags := make(map[string]bool)
	for _, ob := range rawOutbounds {
		tag, protocol, ok := isOutboundHealthEligible(ob, cfg.excludeTags)
		if !ok {
			continue
		}
		seenTags[tag] = true
		obJSON, err := json.Marshal(ob)
		if err != nil {
			continue
		}
		res, testErr := outboundHealthTestFn(string(obJSON), cfg.testURL, string(allOutboundsJSON))
		if msg := m.applyResult(cfg, tag, protocol, res, testErr, outboundHealthNowFn()); msg != "" {
			outboundHealthNotifyFn(msg)
		}
	}

	m.mu.Lock()
	for tag := range m.records {
		if !seenTags[tag] {
			delete(m.records, tag)
		}
	}
	m.lastRunAt = now
	m.mu.Unlock()
}

// GetOutboundHealthSnapshot returns the latest monitor state for Panel Settings.
func (s *OutboundService) GetOutboundHealthSnapshot() OutboundHealthSnapshot {
	cfg := loadOutboundHealthConfig()
	return outboundHealthMonitor.snapshot(cfg)
}

func (m *outboundHealthMonitorState) snapshot(cfg outboundHealthConfig) OutboundHealthSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()

	records := make([]OutboundHealthRecord, 0, len(m.records))
	for _, rec := range m.records {
		records = append(records, *rec)
	}
	sort.Slice(records, func(i, j int) bool {
		return strings.ToLower(records[i].Tag) < strings.ToLower(records[j].Tag)
	})

	lastRunMs := int64(0)
	nextRunMs := int64(0)
	if !m.lastRunAt.IsZero() {
		lastRunMs = m.lastRunAt.UnixMilli()
		if cfg.enable {
			nextRunMs = m.lastRunAt.Add(time.Duration(cfg.interval) * time.Minute).UnixMilli()
		}
	}
	return OutboundHealthSnapshot{
		Running:   m.running.Load(),
		LastRunAt: lastRunMs,
		NextRunAt: nextRunMs,
		Records:   records,
	}
}

// RunOutboundHealthCheck runs a Real Delay sweep over all eligible outbounds.
// When force is false, it exits early if disabled or if the configured interval
// has not elapsed since the previous run.
func (s *OutboundService) RunOutboundHealthCheck(force bool) (*OutboundHealthSnapshot, error) {
	cfg := loadOutboundHealthConfig()
	if !force && !cfg.enable {
		snap := outboundHealthMonitor.snapshot(cfg)
		return &snap, nil
	}
	now := outboundHealthNowFn()
	if !force {
		outboundHealthMonitor.mu.Lock()
		last := outboundHealthMonitor.lastRunAt
		outboundHealthMonitor.mu.Unlock()
		if !last.IsZero() && now.Sub(last) < time.Duration(cfg.interval)*time.Minute {
			snap := outboundHealthMonitor.snapshot(cfg)
			return &snap, nil
		}
	}
	if !outboundHealthMonitor.running.CompareAndSwap(false, true) {
		snap := outboundHealthMonitor.snapshot(cfg)
		return &snap, nil
	}
	defer outboundHealthMonitor.running.Store(false)

	var settingSvc SettingService
	rawTpl, err := settingSvc.GetXrayConfigTemplate()
	if err != nil || strings.TrimSpace(rawTpl) == "" {
		snap := outboundHealthMonitor.snapshot(cfg)
		return &snap, err
	}
	unwrapped := UnwrapXrayTemplateConfig(rawTpl)
	var tpl struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(unwrapped), &tpl); err != nil {
		snap := outboundHealthMonitor.snapshot(cfg)
		return &snap, err
	}

	outboundHealthMonitor.runWithOutbounds(cfg, tpl.Outbounds, now)
	snap := outboundHealthMonitor.snapshot(cfg)
	return &snap, nil
}
