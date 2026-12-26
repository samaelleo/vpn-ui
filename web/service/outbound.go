package service

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"gorm.io/gorm"
)

// OutboundService provides business logic for managing Xray outbound configurations.
// It handles outbound traffic monitoring and statistics.
type OutboundService struct{}

// testSemaphore limits concurrent outbound tests to prevent resource exhaustion.
var testSemaphore sync.Mutex

func (s *OutboundService) AddTraffic(traffics []*xray.Traffic, clientTraffics []*xray.ClientTraffic) (error, bool) {
	var err error
	db := database.GetDB()
	tx := db.Begin()

	defer func() {
		if err != nil {
			tx.Rollback()
		} else {
			tx.Commit()
		}
	}()

	err = s.addOutboundTraffic(tx, traffics)
	if err != nil {
		return err, false
	}

	return nil, false
}

func (s *OutboundService) addOutboundTraffic(tx *gorm.DB, traffics []*xray.Traffic) error {
	if len(traffics) == 0 {
		return nil
	}

	var err error

	for _, traffic := range traffics {
		if traffic.IsOutbound {

			var outbound model.OutboundTraffics

			err = tx.Model(&model.OutboundTraffics{}).Where("tag = ?", traffic.Tag).
				FirstOrCreate(&outbound).Error
			if err != nil {
				return err
			}

			outbound.Tag = traffic.Tag
			outbound.Up = outbound.Up + traffic.Up
			outbound.Down = outbound.Down + traffic.Down
			outbound.Total = outbound.Up + outbound.Down

			err = tx.Save(&outbound).Error
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *OutboundService) GetOutboundsTraffic() ([]*model.OutboundTraffics, error) {
	db := database.GetDB()
	var traffics []*model.OutboundTraffics

	err := db.Model(model.OutboundTraffics{}).Find(&traffics).Error
	if err != nil {
		logger.Warning("Error retrieving OutboundTraffics: ", err)
		return nil, err
	}

	return traffics, nil
}

func (s *OutboundService) ResetOutboundTraffic(tag string) error {
	db := database.GetDB()

	whereText := "tag "
	if tag == "-alltags-" {
		whereText += " <> ?"
	} else {
		whereText += " = ?"
	}

	result := db.Model(model.OutboundTraffics{}).
		Where(whereText, tag).
		Updates(map[string]any{"up": 0, "down": 0, "total": 0})

	err := result.Error
	if err != nil {
		return err
	}

	return nil
}

// TestOutboundResult represents the result of testing an outbound
type TestOutboundResult struct {
	Success    bool   `json:"success"`
	Delay      int64  `json:"delay"` // Delay in milliseconds
	Error      string `json:"error,omitempty"`
	StatusCode int    `json:"statusCode,omitempty"`
	// Exit is the address the outbound actually egresses from, and its country,
	// probed THROUGH the outbound under test. Only filled on success, and only
	// best-effort: an outbound that passed the reachability test but blocks the
	// probe still reports a successful test with no exit info. A POINTER so
	// omitempty actually elides it: omitempty never elides a struct value, so a
	// failed probe would otherwise ship a bare "exit":{} to the client.
	Exit *ExitInfo `json:"exit,omitempty"`
}

// OutboundSpeedResult represents the Download + Upload speed test result for a single outbound.
type OutboundSpeedResult struct {
	Tag          string  `json:"tag"`
	Success      bool    `json:"success"`
	DownloadMbps float64 `json:"downloadMbps"`
	UploadMbps   float64 `json:"uploadMbps"`
	SpeedMb      int     `json:"speedMb"`
	Error        string  `json:"error,omitempty"`
}

// OutboundSpeedBatchStatus describes the in-memory background speed test job across outbounds.
type OutboundSpeedBatchStatus struct {
	Running    bool                           `json:"running"`
	SpeedMb    int                            `json:"speedMb"`
	Total      int                            `json:"total"`
	Completed  int                            `json:"completed"`
	Passed     int                            `json:"passed"`
	Failed     int                            `json:"failed"`
	CurrentTag string                         `json:"currentTag,omitempty"`
	StartedAt  int64                          `json:"startedAt"`
	FinishedAt int64                          `json:"finishedAt"`
	Results    map[string]OutboundSpeedResult `json:"results,omitempty"`
}

var outboundSpeedRunner = struct {
	mu      sync.Mutex
	cancel  context.CancelFunc
	status  OutboundSpeedBatchStatus
	results map[string]OutboundSpeedResult
}{
	results: make(map[string]OutboundSpeedResult),
}

// startTempXrayForOutbound validates an outbound payload, synthesizes any managed VPN/SSH
// tunnels just like the live config does, starts a temporary Xray instance on a local
// SOCKS5 port, and returns a cleanup callback. Caller must invoke cleanup when done.
func (s *OutboundService) startTempXrayForOutbound(outboundJSON, allOutboundsJSON string) (string, int, func(), string) {
	noop := func() {}

	var testOutbound map[string]any
	if err := json.Unmarshal([]byte(outboundJSON), &testOutbound); err != nil {
		return "", 0, noop, fmt.Sprintf("Invalid outbound JSON: %v", err)
	}
	outboundTag, _ := testOutbound["tag"].(string)
	if outboundTag == "" {
		return "", 0, noop, "Outbound has no tag"
	}
	if protocol, _ := testOutbound["protocol"].(string); protocol == "blackhole" || outboundTag == "blocked" {
		return outboundTag, 0, noop, "Blocked/blackhole outbound cannot be tested"
	}

	var allOutbounds []any
	if allOutboundsJSON != "" {
		if err := json.Unmarshal([]byte(allOutboundsJSON), &allOutbounds); err != nil {
			return outboundTag, 0, noop, fmt.Sprintf("Invalid allOutbounds JSON: %v", err)
		}
	}
	if len(allOutbounds) == 0 {
		allOutbounds = []any{testOutbound}
	}

	// Read the stored tunnels ONCE, so the refusal below and the synthesis inside
	// createTestConfig cannot disagree about a tunnel that changed in between.
	tunnels := (&VpnOutboundService{}).List()
	sshTunnels := (&SshOutboundService{}).List()

	if t, ok := findVpnTunnel(tunnels, outboundTag); ok {
		if why := vpnOutNotTestable(t); why != "" {
			return outboundTag, 0, noop, why
		}
	}

	testPort, err := findAvailablePort()
	if err != nil {
		return outboundTag, 0, noop, fmt.Sprintf("Failed to find available port: %v", err)
	}

	testConfig := s.createTestConfig(outboundTag, allOutbounds, testPort, tunnels, sshTunnels)
	testConfigPath, err := createTestConfigPath()
	if err != nil {
		return outboundTag, 0, noop, fmt.Sprintf("Failed to create test config path: %v", err)
	}

	testProcess := xray.NewTestProcess(testConfig, testConfigPath)
	cleanup := func() {
		if testProcess.IsRunning() {
			_ = testProcess.Stop()
		}
		_ = os.Remove(testConfigPath)
	}

	if err := testProcess.Start(); err != nil {
		cleanup()
		return outboundTag, 0, noop, fmt.Sprintf("Failed to start test xray instance: %v", err)
	}

	if err := waitForPort(testPort, 3*time.Second); err != nil {
		var reason string
		if !testProcess.IsRunning() {
			reason = fmt.Sprintf("Xray process exited: %s", testProcess.GetResult())
		} else {
			reason = fmt.Sprintf("Xray failed to start listening: %v", err)
		}
		cleanup()
		return outboundTag, 0, noop, reason
	}

	if !testProcess.IsRunning() {
		reason := fmt.Sprintf("Xray process exited: %s", testProcess.GetResult())
		cleanup()
		return outboundTag, 0, noop, reason
	}

	return outboundTag, testPort, cleanup, ""
}

// TestOutbound tests an outbound by creating a temporary xray instance and measuring response time.
// allOutboundsJSON must be a JSON array of all outbounds; they are copied into the test config
// and then put through the SAME synthesis the live config gets (see createTestConfig), so what
// is measured is what will run. Only the test inbound and a route rule (to the tested outbound
// tag) are added.
func (s *OutboundService) TestOutbound(outboundJSON string, testURL string, allOutboundsJSON string) (*TestOutboundResult, error) {
	if testURL == "" {
		testURL = "https://www.google.com/generate_204"
	}

	// Limit to one concurrent test at a time
	if !testSemaphore.TryLock() {
		return &TestOutboundResult{
			Success: false,
			Error:   "Another outbound test is already running, please wait",
		}, nil
	}
	defer testSemaphore.Unlock()

	_, testPort, cleanup, errMsg := s.startTempXrayForOutbound(outboundJSON, allOutboundsJSON)
	if errMsg != "" {
		return &TestOutboundResult{
			Success: false,
			Error:   errMsg,
		}, nil
	}
	defer cleanup()

	// Test the connection through proxy
	delay, statusCode, err := s.testConnection(testPort, testURL)
	if err != nil {
		return &TestOutboundResult{
			Success: false,
			Error:   err.Error(),
		}, nil
	}

	// The test proved the outbound works; now ask what the far side looks like.
	// Done only on success, and only after the delay measurement, so the extra
	// round trips cannot inflate the reported latency.
	return &TestOutboundResult{
		Success:    true,
		Delay:      delay,
		StatusCode: statusCode,
		Exit:       exitOrNil(s.probeExit(testPort)),
	}, nil
}

// SpeedOutbound runs a Download + Upload speed test through one outbound and stores
// the latest result in memory by outbound tag.
func (s *OutboundService) SpeedOutbound(ctx context.Context, outboundJSON, allOutboundsJSON string, speedMB int) (*OutboundSpeedResult, error) {
	if !testSemaphore.TryLock() {
		return &OutboundSpeedResult{
			Success: false,
			Error:   "Another outbound test is already running, please wait",
		}, nil
	}
	defer testSemaphore.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}
	res := s.runSpeedOutboundLocked(ctx, outboundJSON, allOutboundsJSON, speedMB)
	outboundSpeedRunner.mu.Lock()
	if res.Tag != "" {
		outboundSpeedRunner.results[res.Tag] = *res
	}
	outboundSpeedRunner.mu.Unlock()
	return res, nil
}

func (s *OutboundService) runSpeedOutboundLocked(ctx context.Context, outboundJSON, allOutboundsJSON string, speedMB int) *OutboundSpeedResult {
	reqSpeedMB := normalizeSpeedMB(speedMB)
	outboundTag, testPort, cleanup, errMsg := s.startTempXrayForOutbound(outboundJSON, allOutboundsJSON)
	if errMsg != "" {
		return &OutboundSpeedResult{
			Tag:          outboundTag,
			Success:      false,
			DownloadMbps: -1,
			UploadMbps:   -1,
			SpeedMb:      reqSpeedMB,
			Error:        errMsg,
		}
	}
	defer cleanup()

	client, err := newSocksHTTPClient(testPort, 0)
	if err != nil {
		return &OutboundSpeedResult{
			Tag:          outboundTag,
			Success:      false,
			DownloadMbps: -1,
			UploadMbps:   -1,
			SpeedMb:      reqSpeedMB,
			Error:        err.Error(),
		}
	}
	defer client.CloseIdleConnections()

	maxBytes := int64(reqSpeedMB) << 20
	dlURL := fmt.Sprintf(defaultSpeedDownloadFn, maxBytes)
	dlMbps, ulMbps, speedErr := runProxySpeedProbe(ctx, client, dlURL, defaultSpeedUploadURL, maxBytes)
	res := &OutboundSpeedResult{
		Tag:          outboundTag,
		Success:      speedErr == nil && dlMbps > 0 && ulMbps > 0,
		DownloadMbps: dlMbps,
		UploadMbps:   ulMbps,
		SpeedMb:      reqSpeedMB,
	}
	if speedErr != nil {
		res.Error = speedErr.Error()
	}
	return res
}

type outboundSpeedTarget struct {
	tag  string
	json string
}

func collectTestableOutbounds(allOutboundsJSON string) ([]outboundSpeedTarget, error) {
	var list []map[string]any
	if err := json.Unmarshal([]byte(allOutboundsJSON), &list); err != nil {
		return nil, fmt.Errorf("invalid allOutbounds JSON: %w", err)
	}
	targets := make([]outboundSpeedTarget, 0, len(list))
	for _, ob := range list {
		if !isTemplateItemEnabled(ob) {
			continue
		}
		tag, _ := ob["tag"].(string)
		proto, _ := ob["protocol"].(string)
		if tag == "" || tag == "blocked" || proto == "blackhole" {
			continue
		}
		delete(ob, "enabled")
		raw, err := json.Marshal(ob)
		if err != nil {
			continue
		}
		targets = append(targets, outboundSpeedTarget{tag: tag, json: string(raw)})
	}
	return targets, nil
}

func copyOutboundSpeedResults(src map[string]OutboundSpeedResult) map[string]OutboundSpeedResult {
	dst := make(map[string]OutboundSpeedResult, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

// GetOutboundSpeedBatchStatus returns current/last outbound speed test state and cached per-tag results.
func (s *OutboundService) GetOutboundSpeedBatchStatus() OutboundSpeedBatchStatus {
	outboundSpeedRunner.mu.Lock()
	defer outboundSpeedRunner.mu.Unlock()
	st := outboundSpeedRunner.status
	st.Results = copyOutboundSpeedResults(outboundSpeedRunner.results)
	return st
}

// StopOutboundSpeedBatch cancels an active batch speed test across outbounds.
func (s *OutboundService) StopOutboundSpeedBatch() OutboundSpeedBatchStatus {
	outboundSpeedRunner.mu.Lock()
	if outboundSpeedRunner.status.Running && outboundSpeedRunner.cancel != nil {
		outboundSpeedRunner.cancel()
	}
	st := outboundSpeedRunner.status
	st.Results = copyOutboundSpeedResults(outboundSpeedRunner.results)
	outboundSpeedRunner.mu.Unlock()
	return st
}

// StartOutboundSpeedBatch sequentially runs Download + Upload speed tests across every
// testable outbound in allOutboundsJSON in a cancellable background goroutine.
func (s *OutboundService) StartOutboundSpeedBatch(allOutboundsJSON string, speedMB int) (OutboundSpeedBatchStatus, error) {
	targets, err := collectTestableOutbounds(allOutboundsJSON)
	if err != nil {
		return OutboundSpeedBatchStatus{}, err
	}
	if len(targets) == 0 {
		return OutboundSpeedBatchStatus{}, fmt.Errorf("no testable outbounds found")
	}

	reqSpeedMB := normalizeSpeedMB(speedMB)
	outboundSpeedRunner.mu.Lock()
	if outboundSpeedRunner.status.Running {
		outboundSpeedRunner.mu.Unlock()
		return OutboundSpeedBatchStatus{}, fmt.Errorf("outbound speed test batch is already running")
	}
	ctx, cancel := context.WithCancel(context.Background())
	outboundSpeedRunner.cancel = cancel
	outboundSpeedRunner.status = OutboundSpeedBatchStatus{
		Running:   true,
		SpeedMb:   reqSpeedMB,
		Total:     len(targets),
		StartedAt: time.Now().UnixMilli(),
	}
	st := outboundSpeedRunner.status
	st.Results = copyOutboundSpeedResults(outboundSpeedRunner.results)
	outboundSpeedRunner.mu.Unlock()

	go s.runOutboundSpeedBatch(ctx, targets, allOutboundsJSON, reqSpeedMB)
	return st, nil
}

func (s *OutboundService) runOutboundSpeedBatch(ctx context.Context, targets []outboundSpeedTarget, allOutboundsJSON string, speedMB int) {
	defer func() {
		outboundSpeedRunner.mu.Lock()
		outboundSpeedRunner.status.Running = false
		outboundSpeedRunner.status.CurrentTag = ""
		outboundSpeedRunner.status.FinishedAt = time.Now().UnixMilli()
		outboundSpeedRunner.cancel = nil
		outboundSpeedRunner.mu.Unlock()
	}()

	for _, t := range targets {
		if ctx.Err() != nil {
			return
		}
		outboundSpeedRunner.mu.Lock()
		outboundSpeedRunner.status.CurrentTag = t.tag
		outboundSpeedRunner.mu.Unlock()

		testSemaphore.Lock()
		res := s.runSpeedOutboundLocked(ctx, t.json, allOutboundsJSON, speedMB)
		testSemaphore.Unlock()
		if ctx.Err() != nil {
			return
		}

		outboundSpeedRunner.mu.Lock()
		if res != nil && res.Tag != "" {
			outboundSpeedRunner.results[res.Tag] = *res
		}
		outboundSpeedRunner.status.Completed++
		if res != nil && res.Success {
			outboundSpeedRunner.status.Passed++
		} else {
			outboundSpeedRunner.status.Failed++
		}
		outboundSpeedRunner.mu.Unlock()
	}
}

// exitOrNil drops an exit probe that learned nothing, so the field is absent
// from the response rather than present and blank.
func exitOrNil(e ExitInfo) *ExitInfo {
	if e.Empty() {
		return nil
	}
	return &e
}

// probeExit asks, through the outbound's own SOCKS proxy, which address the
// internet sees and where it is. Best-effort: the outbound has already passed
// its test by this point, so a probe that is blocked, slow or unreachable
// returns an empty ExitInfo rather than failing the test the operator ran.
func (s *OutboundService) probeExit(proxyPort int) ExitInfo {
	proxyURL, err := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", proxyPort))
	if err != nil {
		return ExitInfo{}
	}
	client := &http.Client{
		// Deliberately tighter than the reachability test's 10s: this is
		// decoration, and the operator is watching a spinner while it runs.
		Timeout: 6 * time.Second,
		Transport: &http.Transport{
			Proxy:              http.ProxyURL(proxyURL),
			DialContext:        (&net.Dialer{Timeout: 4 * time.Second}).DialContext,
			MaxIdleConns:       1,
			IdleConnTimeout:    5 * time.Second,
			DisableCompression: true,
		},
	}
	defer client.CloseIdleConnections()
	return LookupExit(client)
}

// createTestConfig creates a test config by copying all outbounds, running the stored VPN
// tunnels over them exactly as the live config build does, and adding only the test inbound
// (SOCKS) and a route rule that sends traffic to the given outbound tag.
//
// THE SYNTHESIS IS NOT OPTIONAL, and leaving it out is what this comment is for. A VPN
// tunnel's row in the template is NOT the outbound Xray runs: applyVpnOutboundsWith rebuilds
// it on every config build, forcing the freedom protocol, the UseIP strategy and the
// SO_BINDTODEVICE pin, dropping mux and dropping sockopt.dialerProxy. Copying the row
// verbatim therefore tested a DIFFERENT outbound from the one in service, and every way it
// could differ was a way the test could lie:
//
//   - a dialerProxy the operator typed into the sockopt form is deleted from the live
//     outbound and was kept by the test. dialerProxy CANCELS the interface pin (DialSystem
//     returns redirect() before the bind ever happens), so the test dialled the proxy and
//     reported the PROXY's exit address for a tunnel that egresses somewhere else entirely.
//     Measured on this box: pin only -> 65.109.217.240 (FI, the tunnel); pin + dialerProxy
//     -> 212.8.240.13 (NL, the proxy). That is the report this function exists to answer.
//   - the pin in the row is a COPY, written when the tunnel was created. A tunnel that
//     redialled onto another device leaves it stale, and a stale pin does not fail: the core
//     swallows the failed BindToDevice at Info level and the socket goes out the host's own
//     WAN. Measured: pin to a device that does not exist -> 216.147.121.163 (the host).
//   - a tunnel that is down is a blackhole in the live config and was a plain freedom
//     outbound in the test, i.e. the test leaked out the host WAN and called it a pass.
//
// The last two matter most, because they are silent: a green delay tag and an exit address
// that is not the tunnel's is the exact tool an operator uses to confirm there is NO leak.
// Both tunnel lists are ARGUMENTS rather than read here, so this stays a pure function of
// what it is given and the tests can pin its behaviour without a database.
func (s *OutboundService) createTestConfig(outboundTag string, allOutbounds []any, testPort int,
	tunnels []VpnOutboundConfig, sshTunnels []SshOutboundConfig) *xray.Config {
	// Test inbound (SOCKS proxy) - only addition to inbounds
	testInbound := xray.InboundConfig{
		Tag:      "test-inbound",
		Listen:   json_util.RawMessage(`"127.0.0.1"`),
		Port:     testPort,
		Protocol: "socks",
		Settings: json_util.RawMessage(`{"auth":"noauth","udp":true}`),
	}

	// Outbounds: copy all, strip panel-only "enabled" flag, and set noKernelTun=true for WireGuard outbounds
	processedOutbounds := make([]any, len(allOutbounds))
	for i, ob := range allOutbounds {
		outbound, ok := ob.(map[string]any)
		if !ok {
			processedOutbounds[i] = ob
			continue
		}
		delete(outbound, "enabled")
		if protocol, ok := outbound["protocol"].(string); ok && protocol == "wireguard" {
			// Set noKernelTun to true for WireGuard outbounds
			if settings, ok := outbound["settings"].(map[string]any); ok {
				settings["noKernelTun"] = true
			} else {
				// Create settings if it doesn't exist
				outbound["settings"] = map[string]any{
					"noKernelTun": true,
				}
			}
		}
		processedOutbounds[i] = outbound
	}
	outboundsJSON, _ := json.Marshal(processedOutbounds)

	// Create routing rule to route all traffic through test outbound
	routingRules := []map[string]any{
		{
			"type":        "field",
			"outboundTag": outboundTag,
			"network":     "tcp,udp",
		},
	}

	routingJSON, _ := json.Marshal(map[string]any{
		"domainStrategy": "AsIs",
		"rules":          routingRules,
	})

	// Disable logging for test process to avoid creating orphaned log files
	logConfig := map[string]any{
		"loglevel": "warning",
		"access":   "none",
		"error":    "none",
		"dnsLog":   false,
	}
	logJSON, _ := json.Marshal(logConfig)

	// Create minimal config
	cfg := &xray.Config{
		LogConfig: json_util.RawMessage(logJSON),
		InboundConfigs: []xray.InboundConfig{
			testInbound,
		},
		OutboundConfigs: json_util.RawMessage(string(outboundsJSON)),
		RouterConfig:    json_util.RawMessage(string(routingJSON)),
		Policy:          json_util.RawMessage(`{}`),
		Stats:           json_util.RawMessage(`{}`),
	}

	// The same two calls the live build makes, in the same order and on the same lists,
	// so the two cannot drift: a change to either synthesis reaches the test
	// automatically. A tunnel that has no row here is APPENDED, which is also what the
	// live build does and is what makes a tunnel testable at all before the operator has
	// pressed Save on the Xray page.
	//
	// SSH is included for the same reason as VPN, in its smaller form: the row is a socks
	// outbound aimed at a loopback port the panel allocated, and the port in the row is a
	// copy. A tunnel that came back on a different port after a restart leaves the row
	// pointing at whatever else took the number, and that is not a connection error, it is
	// a successful test of somebody else's proxy.
	if err := applySshOutboundsWith(cfg, sshTunnels); err != nil {
		logger.Warning("outbound test: could not synthesize the SSH outbounds:", err)
	}
	if err := applyVpnOutboundsWith(cfg, tunnels); err != nil {
		logger.Warning("outbound test: could not synthesize the VPN client outbounds:", err)
	}

	return cfg
}

// vpnOutNotTestable says why a stored tunnel cannot be tested, or "" when it can.
//
// The three conditions are applyVpnOutboundsWith's own fail-closed test, deliberately
// duplicated rather than inferred from the config it produces: reading a blackhole back out
// of the marshalled outbounds would say WHAT happened and not WHY, and "enabled but the
// device is gone" and "switched off" want different sentences.
func vpnOutNotTestable(t VpnOutboundConfig) string {
	switch {
	case !t.Enable:
		return fmt.Sprintf("the %q tunnel is switched off, so there is nothing to test. "+
			"The live config blackholes this tag while it is off, which is why the test refuses "+
			"rather than measuring the host's own connection and calling it a pass", t.Tag)
	case t.Iface == "":
		return fmt.Sprintf("the %q tunnel has no network device, so it never came up. "+
			"Re-save the outbound to dial it again, and read the client log if it still fails", t.Tag)
	case vpnOutIfaceGone(t.Iface):
		return fmt.Sprintf("the %q tunnel claims device %q, which is not on this host: the tunnel "+
			"is down. Traffic on this tag is blackholed until it comes back, which is deliberate - "+
			"an outbound pinned to a device that is gone does NOT fail, it silently leaves through "+
			"the host's own WAN", t.Tag, t.Iface)
	}
	return ""
}

// testConnection tests the connection through the proxy and measures delay.
// It performs a warmup request first to establish the SOCKS connection and populate DNS caches,
// then measures the second request for a more accurate latency reading.
func (s *OutboundService) testConnection(proxyPort int, testURL string) (int64, int, error) {
	// Create SOCKS5 proxy URL
	proxyURL := fmt.Sprintf("socks5://127.0.0.1:%d", proxyPort)

	// Parse proxy URL
	proxyURLParsed, err := url.Parse(proxyURL)
	if err != nil {
		return 0, 0, common.NewErrorf("Invalid proxy URL: %v", err)
	}

	// Create HTTP client with proxy and keep-alive for connection reuse
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURLParsed),
			DialContext: (&net.Dialer{
				Timeout:   5 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			MaxIdleConns:       1,
			IdleConnTimeout:    10 * time.Second,
			DisableCompression: true,
		},
	}

	// Warmup request: establishes SOCKS/TLS connection, DNS, and TCP to the target.
	// This mirrors real-world usage where connections are reused.
	warmupResp, err := client.Get(testURL)
	if err != nil {
		return 0, 0, common.NewErrorf("Request failed: %v", err)
	}
	io.Copy(io.Discard, warmupResp.Body)
	warmupResp.Body.Close()

	// Measure the actual request on the warm connection
	startTime := time.Now()
	resp, err := client.Get(testURL)
	delay := time.Since(startTime).Milliseconds()

	if err != nil {
		return 0, 0, common.NewErrorf("Request failed: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	return delay, resp.StatusCode, nil
}

// waitForPort polls until the given TCP port is accepting connections or the timeout expires.
func waitForPort(port int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("port %d not ready after %v", port, timeout)
}

// findAvailablePort finds an available port for testing
func findAvailablePort() (int, error) {
	listener, err := net.Listen("tcp", ":0")
	if err != nil {
		return 0, err
	}
	defer listener.Close()

	addr := listener.Addr().(*net.TCPAddr)
	return addr.Port, nil
}

// createTestConfigPath returns a unique path for a temporary xray config file in the bin folder.
// The temp file is created and closed so the path is reserved; Start() will overwrite it.
func createTestConfigPath() (string, error) {
	tmpFile, err := os.CreateTemp(config.GetBinFolderPath(), "xray_test_*.json")
	if err != nil {
		return "", err
	}
	path := tmpFile.Name()
	if err := tmpFile.Close(); err != nil {
		os.Remove(path)
		return "", err
	}
	return path, nil
}

// OutboundProxyOption describes one selectable Xray outbound for proxying panel downloads.
type OutboundProxyOption struct {
	Tag      string `json:"tag"`
	Protocol string `json:"protocol"`
}

// extractProxyOutboundOptions lists all usable Xray outbounds from the stored template JSON
// plus configured SSH and VPN client tunnels, skipping direct/blackhole entries.
func extractProxyOutboundOptions(templateJSON string, sshTunnels []SshOutboundConfig, vpnTunnels []VpnOutboundConfig) []OutboundProxyOption {
	unwrapped := UnwrapXrayTemplateConfig(templateJSON)
	var tpl map[string]any
	if unwrapped != "" {
		_ = json.Unmarshal([]byte(unwrapped), &tpl)
	}
	options := make([]OutboundProxyOption, 0)
	seen := make(map[string]bool)
	addOption := func(tag, proto string) {
		tag = strings.TrimSpace(tag)
		if tag == "" || seen[tag] {
			return
		}
		if strings.EqualFold(tag, "direct") || strings.EqualFold(tag, "blocked") || strings.EqualFold(proto, "blackhole") {
			return
		}
		seen[tag] = true
		options = append(options, OutboundProxyOption{
			Tag:      tag,
			Protocol: proto,
		})
	}

	disabledTags := make(map[string]bool)
	if rawObs, ok := tpl["outbounds"].([]any); ok {
		for _, item := range rawObs {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			tag, _ := m["tag"].(string)
			proto, _ := m["protocol"].(string)
			if !isTemplateItemEnabled(m) {
				if tag != "" {
					disabledTags[tag] = true
				}
				continue
			}
			addOption(tag, proto)
		}
	}
	for _, ssh := range sshTunnels {
		if disabledTags[ssh.Tag] {
			continue
		}
		addOption(ssh.Tag, "ssh")
	}
	for _, vpn := range vpnTunnels {
		if vpn.Enable && !disabledTags[vpn.Tag] {
			proto := vpn.Kind
			if proto == "" {
				proto = "vpn"
			}
			addOption(vpn.Tag, proto)
		}
	}
	return options
}

// ListProxyOutboundOptions returns all Xray outbounds available to proxy update downloads.
func (s *OutboundService) ListProxyOutboundOptions() []OutboundProxyOption {
	rawTpl, _ := (&SettingService{}).GetXrayConfigTemplate()
	sshTunnels := (&SshOutboundService{}).List()
	vpnTunnels := (&VpnOutboundService{}).List()
	return extractProxyOutboundOptions(rawTpl, sshTunnels, vpnTunnels)
}

func resolveOutboundForTag(templateJSON, tag string, sshTunnels []SshOutboundConfig, vpnTunnels []VpnOutboundConfig) (string, string, bool) {
	tag = strings.TrimSpace(tag)
	if tag == "" {
		return "", "", false
	}
	unwrapped := UnwrapXrayTemplateConfig(templateJSON)
	var tpl map[string]any
	if unwrapped != "" {
		_ = json.Unmarshal([]byte(unwrapped), &tpl)
	}
	rawObs, _ := tpl["outbounds"].([]any)
	allJSON := "[]"
	if len(rawObs) > 0 {
		if b, err := json.Marshal(rawObs); err == nil {
			allJSON = string(b)
		}
	}
	for _, item := range rawObs {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		obTag, _ := m["tag"].(string)
		obProto, _ := m["protocol"].(string)
		if obTag == tag {
			if !isTemplateItemEnabled(m) || obProto == "blackhole" || strings.EqualFold(obTag, "blocked") {
				return "", "", false
			}
			b, err := json.Marshal(m)
			if err != nil {
				return "", "", false
			}
			return string(b), allJSON, true
		}
	}
	for _, ssh := range sshTunnels {
		if ssh.Tag == tag {
			b, _ := json.Marshal(map[string]any{"tag": tag, "protocol": "socks"})
			return string(b), allJSON, true
		}
	}
	for _, vpn := range vpnTunnels {
		if vpn.Enable && vpn.Tag == tag {
			b, _ := json.Marshal(map[string]any{"tag": tag, "protocol": "freedom"})
			return string(b), allJSON, true
		}
	}
	return "", "", false
}

// normalizeUpdateProxyDomain trims whitespace/trailing slashes and prepends
// https:// when no http/https scheme is provided. Returns "" if empty or invalid.
func normalizeUpdateProxyDomain(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	lower := strings.ToLower(raw)
	if !strings.Contains(lower, "://") {
		raw = "https://" + raw
	}
	raw = strings.TrimRight(raw, "/")
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return ""
	}
	return raw
}

func isGitHubUpdateHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	switch h {
	case "github.com", "api.github.com", "codeload.github.com",
		"raw.githubusercontent.com", "objects.githubusercontent.com",
		"release-assets.githubusercontent.com":
		return true
	}
	return strings.HasSuffix(h, ".githubusercontent.com")
}

// rewriteURLWithProxyDomain prefixes GitHub URLs with proxyBase (e.g.
// https://gh.example.com/https://github.com/...). Skips non-GitHub hosts and
// URLs already targeting proxyBase to avoid double-wrapping on redirects.
func rewriteURLWithProxyDomain(orig *url.URL, proxyBase string) (*url.URL, bool) {
	if orig == nil || proxyBase == "" {
		return orig, false
	}
	baseURL, err := url.Parse(proxyBase)
	if err != nil || baseURL.Hostname() == "" {
		return orig, false
	}
	if strings.EqualFold(orig.Hostname(), baseURL.Hostname()) {
		return orig, false
	}
	if !isGitHubUpdateHost(orig.Hostname()) {
		return orig, false
	}
	rewritten, err := url.Parse(strings.TrimRight(proxyBase, "/") + "/" + orig.String())
	if err != nil {
		return orig, false
	}
	return rewritten, true
}

type githubProxyDomainTransport struct {
	base      http.RoundTripper
	proxyBase string
}

func (t *githubProxyDomainTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if rewritten, ok := rewriteURLWithProxyDomain(req.URL, t.proxyBase); ok {
		clone := req.Clone(req.Context())
		clone.URL = rewritten
		clone.Host = ""
		return t.base.RoundTrip(clone)
	}
	return t.base.RoundTrip(req)
}

// NewUpdateHTTPClient returns an HTTP client configured for panel update and
// geofile downloads. When panelUpdateProxyDomainEnable is active with a valid
// domain, GitHub URLs are rewritten through that proxy domain. Otherwise it
// routes through panelUpdateProxyOutbound (when set) via an isolated temporary
// Xray SOCKS5 instance. Always invoke the returned cleanup callback.
func (s *OutboundService) NewUpdateHTTPClient(timeout time.Duration) (*http.Client, func(), error) {
	var settingSvc SettingService
	if useDomain, _ := settingSvc.GetPanelUpdateProxyDomainEnable(); useDomain {
		rawDomain, _ := settingSvc.GetPanelUpdateProxyDomain()
		proxyBase := normalizeUpdateProxyDomain(rawDomain)
		if proxyBase == "" {
			return nil, func() {}, fmt.Errorf("update proxy domain is enabled but invalid or empty: %q", rawDomain)
		}
		baseTransport := &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout:   20 * time.Second,
			ResponseHeaderTimeout: 45 * time.Second,
		}
		return &http.Client{
			Timeout: timeout,
			Transport: &githubProxyDomainTransport{
				base:      baseTransport,
				proxyBase: proxyBase,
			},
		}, func() {}, nil
	}
	tag, _ := settingSvc.GetPanelUpdateProxyOutbound()
	return s.newHTTPClientForOutboundTag(tag, timeout)
}

func (s *OutboundService) newHTTPClientForOutboundTag(tag string, timeout time.Duration) (*http.Client, func(), error) {
	noop := func() {}
	tag = strings.TrimSpace(tag)
	if tag == "" || strings.EqualFold(tag, "direct") {
		return &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				DialContext:           (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
				TLSHandshakeTimeout:   15 * time.Second,
				ResponseHeaderTimeout: 30 * time.Second,
			},
		}, noop, nil
	}

	rawTpl, err := (&SettingService{}).GetXrayConfigTemplate()
	if err != nil {
		return nil, noop, fmt.Errorf("cannot load Xray template for update proxy outbound %q: %w", tag, err)
	}
	sshTunnels := (&SshOutboundService{}).List()
	vpnTunnels := (&VpnOutboundService{}).List()
	obJSON, allObsJSON, ok := resolveOutboundForTag(rawTpl, tag, sshTunnels, vpnTunnels)
	if !ok {
		return nil, noop, fmt.Errorf("configured update proxy outbound %q was not found in Xray outbounds", tag)
	}

	_, proxyPort, cleanup, errMsg := s.startTempXrayForOutbound(obJSON, allObsJSON)
	if errMsg != "" {
		return nil, noop, fmt.Errorf("failed to start proxy outbound %q: %s", tag, errMsg)
	}

	proxyURL, err := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", proxyPort))
	if err != nil {
		cleanup()
		return nil, noop, err
	}
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:                 http.ProxyURL(proxyURL),
			DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout:   20 * time.Second,
			ResponseHeaderTimeout: 45 * time.Second,
		},
	}
	return client, cleanup, nil
}
