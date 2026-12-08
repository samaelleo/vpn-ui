package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

const (
	subTestModeScan        = "scan"
	subTestModeUrlTest     = "urltest"
	subTestModeSpeed       = "speed"
	subFetchMaxBytes       = 10 << 20 // 10 MiB
	subBatchChunkSize      = 25
	subSpeedBatchChunkSize = 10
	subBatchWorkers        = 8
	defaultSubTestURL      = "https://www.google.com/generate_204"
	defaultSpeedTestMB     = 30
	maxSpeedTestMB         = 100
	speedTestMaxPhaseTime  = 12 * time.Second
	defaultSpeedDownloadFn = "https://speed.cloudflare.com/__down?bytes=%d"
	defaultSpeedUploadURL  = "https://speed.cloudflare.com/__up"
)

type OutboundSubSummary struct {
	model.OutboundSubscription
	Nodes       []model.OutboundSubNode `json:"nodes"`
	TotalCount  int                     `json:"totalCount"`
	PassedCount int                     `json:"passedCount"`
	FailedCount int                     `json:"failedCount"`
}

type OutboundSubTestStatus struct {
	Running    bool   `json:"running"`
	SubId      int    `json:"subId"`
	Mode       string `json:"mode"`
	TestUrl    string `json:"testUrl"`
	SpeedMb    int    `json:"speedMb"`
	Total      int    `json:"total"`
	Completed  int    `json:"completed"`
	Passed     int    `json:"passed"`
	Failed     int    `json:"failed"`
	StartedAt  int64  `json:"startedAt"`
	FinishedAt int64  `json:"finishedAt"`
	Error      string `json:"error,omitempty"`
}

type OutboundSubService struct{}

var subFetchHTTPClient = &http.Client{
	Timeout: 20 * time.Second,
}

var subDBWriteMu sync.Mutex

var subTestRunner = struct {
	mu     sync.Mutex
	cancel context.CancelFunc
	status OutboundSubTestStatus
}{}

func sanitizeHttpURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errors.New("URL scheme must be http or https")
	}
	if u.Host == "" {
		return "", errors.New("URL host is required")
	}
	return u.String(), nil
}

func fetchSubscriptionBody(rawURL string) (string, error) {
	cleanURL, err := sanitizeHttpURL(rawURL)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequest(http.MethodGet, cleanURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "v2rayN/6.0")
	resp, err := subFetchHTTPClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d from subscription endpoint", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, subFetchMaxBytes))
	if err != nil {
		return "", err
	}
	return string(body), nil
}

func buildNodesFromRawBody(subId int, body string, existingByFP map[string]model.OutboundSubNode) ([]model.OutboundSubNode, int) {
	links := SplitSubscriptionLinks(body)
	nodes := make([]model.OutboundSubNode, 0, len(links))
	skipped := 0
	for _, raw := range links {
		parsed, err := ParseShareLinkToOutbound(raw)
		if err != nil {
			skipped++
			continue
		}
		node := model.OutboundSubNode{
			SubId:        subId,
			SortOrder:    len(nodes),
			RawLink:      parsed.RawLink,
			Fingerprint:  parsed.Fingerprint,
			Remark:       parsed.Remark,
			Protocol:     parsed.Protocol,
			Address:      parsed.Address,
			Port:         parsed.Port,
			OutboundJSON: parsed.OutboundJSON,
		}
		if prev, ok := existingByFP[parsed.Fingerprint]; ok {
			node.ExitIP = prev.ExitIP
			node.CountryCode = prev.CountryCode
			node.Datacenter = prev.Datacenter
			node.Asn = prev.Asn
			node.ScanDelay = prev.ScanDelay
			node.UrlTestDelay = prev.UrlTestDelay
			node.UrlTestCode = prev.UrlTestCode
			node.DownloadMbps = prev.DownloadMbps
			node.UploadMbps = prev.UploadMbps
			node.LastError = prev.LastError
			node.LastCheckedAt = prev.LastCheckedAt
		}
		nodes = append(nodes, node)
	}
	return nodes, skipped
}

// ListSubscriptions returns all saved outbound subscriptions with their parsed nodes.
func (s *OutboundSubService) ListSubscriptions() ([]OutboundSubSummary, error) {
	db := database.GetDB()
	var subs []model.OutboundSubscription
	if err := db.Order("id desc").Find(&subs).Error; err != nil {
		return nil, err
	}
	var allNodes []model.OutboundSubNode
	if err := db.Order("sub_id asc, sort_order asc, id asc").Find(&allNodes).Error; err != nil {
		return nil, err
	}
	bySub := make(map[int][]model.OutboundSubNode, len(subs))
	for _, n := range allNodes {
		bySub[n.SubId] = append(bySub[n.SubId], n)
	}
	out := make([]OutboundSubSummary, 0, len(subs))
	for _, sub := range subs {
		nodes := bySub[sub.Id]
		if nodes == nil {
			nodes = []model.OutboundSubNode{}
		}
		passed, failed := 0, 0
		for _, n := range nodes {
			if n.ScanDelay > 0 || n.UrlTestDelay > 0 || n.DownloadMbps > 0 || n.UploadMbps > 0 {
				passed++
			} else if n.ScanDelay < 0 || n.UrlTestDelay < 0 || n.DownloadMbps < 0 || n.UploadMbps < 0 {
				failed++
			}
		}
		out = append(out, OutboundSubSummary{
			OutboundSubscription: sub,
			Nodes:                nodes,
			TotalCount:           len(nodes),
			PassedCount:          passed,
			FailedCount:          failed,
		})
	}
	return out, nil
}

// AddSubscription fetches/parses a subscription URL (or raw pasted link text), persists
// the subscription and all parsed nodes, and returns the created summary.
func (s *OutboundSubService) AddSubscription(name, subURL, rawLinks string) (*OutboundSubSummary, int, error) {
	name = strings.TrimSpace(name)
	subURL = strings.TrimSpace(subURL)
	rawLinks = strings.TrimSpace(rawLinks)

	if subURL == "" && rawLinks == "" {
		return nil, 0, errors.New("subscription URL or config list is required")
	}

	payload := rawLinks
	var fetchErr string
	now := time.Now().UnixMilli()
	fetchedAt := int64(0)
	if subURL != "" {
		var err error
		payload, err = fetchSubscriptionBody(subURL)
		if err != nil {
			return nil, 0, fmt.Errorf("fetch subscription: %w", err)
		}
		fetchedAt = now
		if name == "" {
			if u, parseErr := url.Parse(subURL); parseErr == nil && u.Host != "" {
				name = u.Host
			}
		}
	}
	if name == "" {
		name = "Subscription " + time.Now().Format("15:04:05")
	}

	sub := model.OutboundSubscription{
		Name:          name,
		Url:           subURL,
		LastFetchedAt: fetchedAt,
		LastError:     fetchErr,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	parsedCheck, skipped := buildNodesFromRawBody(0, payload, nil)
	if len(parsedCheck) == 0 {
		return nil, skipped, errors.New("no valid proxy configs found in subscription")
	}

	db := database.GetDB()
	subDBWriteMu.Lock()
	defer subDBWriteMu.Unlock()

	tx := db.Begin()
	if err := tx.Create(&sub).Error; err != nil {
		tx.Rollback()
		return nil, skipped, err
	}
	for i := range parsedCheck {
		parsedCheck[i].SubId = sub.Id
	}
	if err := tx.CreateInBatches(&parsedCheck, 200).Error; err != nil {
		tx.Rollback()
		return nil, skipped, err
	}
	if err := tx.Commit().Error; err != nil {
		return nil, skipped, err
	}

	return &OutboundSubSummary{
		OutboundSubscription: sub,
		Nodes:                parsedCheck,
		TotalCount:           len(parsedCheck),
	}, skipped, nil
}

// RefreshSubscription re-downloads a saved subscription URL, updates nodes while keeping
// prior scan/test metrics for unchanged configs, and returns the refreshed summary.
func (s *OutboundSubService) RefreshSubscription(subId int) (*OutboundSubSummary, int, error) {
	db := database.GetDB()
	var sub model.OutboundSubscription
	if err := db.First(&sub, subId).Error; err != nil {
		return nil, 0, fmt.Errorf("subscription %d not found", subId)
	}
	if strings.TrimSpace(sub.Url) == "" {
		return nil, 0, errors.New("this subscription was imported from raw text and has no refresh URL")
	}

	payload, err := fetchSubscriptionBody(sub.Url)
	now := time.Now().UnixMilli()
	if err != nil {
		subDBWriteMu.Lock()
		_ = db.Model(&sub).Updates(map[string]any{
			"last_error": err.Error(),
			"updated_at": now,
		}).Error
		subDBWriteMu.Unlock()
		return nil, 0, fmt.Errorf("fetch subscription: %w", err)
	}

	var existingNodes []model.OutboundSubNode
	if err := db.Where("sub_id = ?", subId).Find(&existingNodes).Error; err != nil {
		return nil, 0, err
	}
	existingByFP := make(map[string]model.OutboundSubNode, len(existingNodes))
	for _, n := range existingNodes {
		if n.Fingerprint != "" {
			existingByFP[n.Fingerprint] = n
		}
	}

	newNodes, skipped := buildNodesFromRawBody(subId, payload, existingByFP)
	if len(newNodes) == 0 {
		return nil, skipped, errors.New("refreshed subscription returned zero valid configs")
	}

	subDBWriteMu.Lock()
	defer subDBWriteMu.Unlock()

	tx := db.Begin()
	if err := tx.Where("sub_id = ?", subId).Delete(&model.OutboundSubNode{}).Error; err != nil {
		tx.Rollback()
		return nil, skipped, err
	}
	if err := tx.CreateInBatches(&newNodes, 200).Error; err != nil {
		tx.Rollback()
		return nil, skipped, err
	}
	if err := tx.Model(&sub).Updates(map[string]any{
		"last_fetched_at": now,
		"last_error":      "",
		"updated_at":      now,
	}).Error; err != nil {
		tx.Rollback()
		return nil, skipped, err
	}
	if err := tx.Commit().Error; err != nil {
		return nil, skipped, err
	}

	sub.LastFetchedAt = now
	sub.LastError = ""
	sub.UpdatedAt = now
	passed, failed := 0, 0
	for _, n := range newNodes {
		if n.ScanDelay > 0 || n.UrlTestDelay > 0 {
			passed++
		} else if n.ScanDelay < 0 || n.UrlTestDelay < 0 {
			failed++
		}
	}
	return &OutboundSubSummary{
		OutboundSubscription: sub,
		Nodes:                newNodes,
		TotalCount:           len(newNodes),
		PassedCount:          passed,
		FailedCount:          failed,
	}, skipped, nil
}

// DeleteSubscription cancels any active test for subId and removes the subscription + nodes.
func (s *OutboundSubService) DeleteSubscription(subId int) error {
	subTestRunner.mu.Lock()
	if subTestRunner.status.Running && (subTestRunner.status.SubId == subId || subTestRunner.status.SubId == 0) {
		if subTestRunner.cancel != nil {
			subTestRunner.cancel()
		}
	}
	subTestRunner.mu.Unlock()

	db := database.GetDB()
	subDBWriteMu.Lock()
	defer subDBWriteMu.Unlock()

	tx := db.Begin()
	if err := tx.Where("sub_id = ?", subId).Delete(&model.OutboundSubNode{}).Error; err != nil {
		tx.Rollback()
		return err
	}
	if err := tx.Delete(&model.OutboundSubscription{}, subId).Error; err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit().Error
}

// GetTestStatus returns the current/last background test run status.
func (s *OutboundSubService) GetTestStatus() OutboundSubTestStatus {
	subTestRunner.mu.Lock()
	defer subTestRunner.mu.Unlock()
	return subTestRunner.status
}

// StopTestJob cancels the active background subscription test, if any.
func (s *OutboundSubService) StopTestJob() OutboundSubTestStatus {
	subTestRunner.mu.Lock()
	if subTestRunner.status.Running && subTestRunner.cancel != nil {
		subTestRunner.cancel()
	}
	st := subTestRunner.status
	subTestRunner.mu.Unlock()
	return st
}

// StartTestJob launches a background batched check/scan, URL test, or speed test
// across either specific nodeIds (for filtered UI testing) or all nodes in subId.
func (s *OutboundSubService) StartTestJob(subId int, nodeIds []int, mode, testURL string, speedMB ...int) (OutboundSubTestStatus, error) {
	mode = normalizeSubTestMode(mode)
	resolvedURL := ""
	if mode == subTestModeUrlTest {
		var err error
		resolvedURL, err = resolveSubTestURL(testURL)
		if err != nil {
			return OutboundSubTestStatus{}, err
		}
	}
	reqSpeedMB := normalizeSpeedMB(firstIntOrZero(speedMB))

	nodes, err := loadNodesForTest(subId, nodeIds)
	if err != nil {
		return OutboundSubTestStatus{}, err
	}
	if len(nodes) == 0 {
		return OutboundSubTestStatus{}, errors.New("no matching configs to test")
	}

	subTestRunner.mu.Lock()
	if subTestRunner.status.Running {
		subTestRunner.mu.Unlock()
		return OutboundSubTestStatus{}, errors.New("a background test is already running")
	}
	ctx, cancel := context.WithCancel(context.Background())
	subTestRunner.cancel = cancel
	subTestRunner.status = OutboundSubTestStatus{
		Running:   true,
		SubId:     subId,
		Mode:      mode,
		TestUrl:   resolvedURL,
		SpeedMb:   reqSpeedMB,
		Total:     len(nodes),
		StartedAt: time.Now().UnixMilli(),
	}
	st := subTestRunner.status
	subTestRunner.mu.Unlock()

	go s.runBatchJob(ctx, nodes, mode, resolvedURL, reqSpeedMB)
	return st, nil
}

// TestSingleNode synchronously runs "scan", "urltest", or "speed" on one saved
// node and persists its updated metrics to SQLite.
func (s *OutboundSubService) TestSingleNode(nodeId int, mode, testURL string, speedMB ...int) (*model.OutboundSubNode, error) {
	mode = normalizeSubTestMode(mode)
	resolvedURL := ""
	if mode == subTestModeUrlTest {
		var err error
		resolvedURL, err = resolveSubTestURL(testURL)
		if err != nil {
			return nil, err
		}
	}
	reqSpeedMB := normalizeSpeedMB(firstIntOrZero(speedMB))

	db := database.GetDB()
	var node model.OutboundSubNode
	if err := db.First(&node, nodeId).Error; err != nil {
		return nil, fmt.Errorf("config node %d not found", nodeId)
	}

	updated := s.runNodeSliceChunk(context.Background(), []model.OutboundSubNode{node}, mode, resolvedURL, reqSpeedMB, nil)
	if len(updated) == 0 {
		return &node, nil
	}
	return &updated[0], nil
}

func firstIntOrZero(vals []int) int {
	if len(vals) > 0 {
		return vals[0]
	}
	return 0
}

func normalizeSpeedMB(mb int) int {
	if mb <= 0 {
		return defaultSpeedTestMB
	}
	if mb > maxSpeedTestMB {
		return maxSpeedTestMB
	}
	return mb
}

func normalizeSubTestMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case subTestModeUrlTest, "url", "url-test":
		return subTestModeUrlTest
	case subTestModeSpeed, "speedtest", "speed-test":
		return subTestModeSpeed
	default:
		return subTestModeScan
	}
}

func resolveSubTestURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		var settingSvc SettingService
		if saved, err := settingSvc.GetXrayOutboundTestUrl(); err == nil && strings.TrimSpace(saved) != "" {
			raw = strings.TrimSpace(saved)
		} else {
			raw = defaultSubTestURL
		}
	}
	return sanitizeHttpURL(raw)
}

func loadNodesForTest(subId int, nodeIds []int) ([]model.OutboundSubNode, error) {
	db := database.GetDB()
	q := db.Model(&model.OutboundSubNode{}).Order("sort_order asc, id asc")
	if subId > 0 {
		q = q.Where("sub_id = ?", subId)
	}
	if len(nodeIds) > 0 {
		q = q.Where("id IN ?", nodeIds)
	}
	var nodes []model.OutboundSubNode
	if err := q.Find(&nodes).Error; err != nil {
		return nil, err
	}
	return nodes, nil
}

func isNodeModePass(res model.OutboundSubNode, mode string) bool {
	switch mode {
	case subTestModeScan:
		return res.ScanDelay > 0
	case subTestModeUrlTest:
		return res.UrlTestDelay > 0
	case subTestModeSpeed:
		return res.DownloadMbps > 0 && res.UploadMbps > 0
	default:
		return false
	}
}

func (s *OutboundSubService) runBatchJob(ctx context.Context, nodes []model.OutboundSubNode, mode, testURL string, speedMB int) {
	defer func() {
		subTestRunner.mu.Lock()
		subTestRunner.status.Running = false
		subTestRunner.status.FinishedAt = time.Now().UnixMilli()
		subTestRunner.cancel = nil
		subTestRunner.mu.Unlock()
	}()

	chunkSize := subBatchChunkSize
	if mode == subTestModeSpeed {
		chunkSize = subSpeedBatchChunkSize
	}

	recordProgress := func(res model.OutboundSubNode) {
		subTestRunner.mu.Lock()
		subTestRunner.status.Completed++
		if isNodeModePass(res, mode) {
			subTestRunner.status.Passed++
		} else {
			subTestRunner.status.Failed++
		}
		subTestRunner.mu.Unlock()
	}

	for start := 0; start < len(nodes); start += chunkSize {
		if ctx.Err() != nil {
			return
		}
		end := start + chunkSize
		if end > len(nodes) {
			end = len(nodes)
		}
		s.runNodeSliceChunk(ctx, nodes[start:end], mode, testURL, speedMB, recordProgress)
	}
}

func allocateBatchPorts(count int) ([]int, error) {
	listeners := make([]net.Listener, 0, count)
	ports := make([]int, 0, count)
	closeAll := func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}
	for i := 0; i < count; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			closeAll()
			return nil, err
		}
		listeners = append(listeners, ln)
		ports = append(ports, ln.Addr().(*net.TCPAddr).Port)
	}
	closeAll()
	return ports, nil
}

func buildBatchTestXrayConfig(nodes []model.OutboundSubNode, ports []int) (*xray.Config, error) {
	inbounds := make([]xray.InboundConfig, 0, len(nodes))
	outbounds := make([]any, 0, len(nodes))
	rules := make([]map[string]any, 0, len(nodes))

	for i, node := range nodes {
		var obMap map[string]any
		if err := json.Unmarshal([]byte(node.OutboundJSON), &obMap); err != nil {
			return nil, fmt.Errorf("node %d invalid outbound JSON: %w", node.Id, err)
		}
		inTag := fmt.Sprintf("sub-in-%d", node.Id)
		outTag := fmt.Sprintf("sub-out-%d", node.Id)
		obMap["tag"] = outTag
		if protoName, _ := obMap["protocol"].(string); protoName == "wireguard" {
			if st, ok := obMap["settings"].(map[string]any); ok {
				st["noKernelTun"] = true
			} else {
				obMap["settings"] = map[string]any{"noKernelTun": true}
			}
		}

		inbounds = append(inbounds, xray.InboundConfig{
			Tag:      inTag,
			Listen:   json_util.RawMessage(`"127.0.0.1"`),
			Port:     ports[i],
			Protocol: "socks",
			Settings: json_util.RawMessage(`{"auth":"noauth","udp":true}`),
		})
		outbounds = append(outbounds, obMap)
		rules = append(rules, map[string]any{
			"type":        "field",
			"inboundTag":  []string{inTag},
			"outboundTag": outTag,
		})
	}

	outboundsJSON, _ := json.Marshal(outbounds)
	routingJSON, _ := json.Marshal(map[string]any{
		"domainStrategy": "AsIs",
		"rules":          rules,
	})
	logJSON, _ := json.Marshal(map[string]any{
		"loglevel": "error",
		"access":   "none",
		"error":    "none",
		"dnsLog":   false,
	})

	return &xray.Config{
		LogConfig:       json_util.RawMessage(logJSON),
		InboundConfigs:  inbounds,
		OutboundConfigs: json_util.RawMessage(string(outboundsJSON)),
		RouterConfig:    json_util.RawMessage(string(routingJSON)),
		Policy:          json_util.RawMessage(`{}`),
		Stats:           json_util.RawMessage(`{}`),
	}, nil
}

func (s *OutboundSubService) runNodeSliceChunk(ctx context.Context, chunk []model.OutboundSubNode, mode, testURL string, speedMB int, onProgress func(model.OutboundSubNode)) []model.OutboundSubNode {
	if len(chunk) == 0 || ctx.Err() != nil {
		return nil
	}

	ports, err := allocateBatchPorts(len(chunk))
	if err != nil {
		return s.markChunkError(chunk, mode, fmt.Sprintf("allocate test ports: %v", err), onProgress)
	}

	cfg, err := buildBatchTestXrayConfig(chunk, ports)
	if err != nil {
		if len(chunk) == 1 {
			return s.markChunkError(chunk, mode, err.Error(), onProgress)
		}
		return s.bisectChunk(ctx, chunk, mode, testURL, speedMB, onProgress)
	}

	cfgPath, err := createTestConfigPath()
	if err != nil {
		return s.markChunkError(chunk, mode, fmt.Sprintf("create test config: %v", err), onProgress)
	}
	proc := xray.NewTestProcess(cfg, cfgPath)
	if err := proc.Start(); err != nil {
		_ = os.Remove(cfgPath)
		if len(chunk) == 1 {
			return s.markChunkError(chunk, mode, fmt.Sprintf("start xray: %v", err), onProgress)
		}
		return s.bisectChunk(ctx, chunk, mode, testURL, speedMB, onProgress)
	}

	portErr := waitForPort(ports[0], 3*time.Second)
	if portErr != nil || !proc.IsRunning() {
		errMsg := "xray test process exited"
		if proc.IsRunning() {
			errMsg = portErr.Error()
			_ = proc.Stop()
		} else if res := proc.GetResult(); res != "" {
			errMsg = res
		}
		_ = os.Remove(cfgPath)
		if len(chunk) == 1 {
			return s.markChunkError(chunk, mode, errMsg, onProgress)
		}
		return s.bisectChunk(ctx, chunk, mode, testURL, speedMB, onProgress)
	}

	out := make([]model.OutboundSubNode, len(chunk))
	copy(out, chunk)
	probed := make([]bool, len(chunk))

	jobs := make(chan int, len(chunk))
	var wg sync.WaitGroup
	workers := subBatchWorkers
	if mode == subTestModeSpeed {
		// Run speed tests sequentially so each node utilizes the full link bandwidth.
		workers = 1
	}
	if workers > len(chunk) {
		workers = len(chunk)
	}

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if ctx.Err() != nil {
					continue
				}
				probeAndPersistNode(ctx, &out[idx], ports[idx], mode, testURL, speedMB)
				probed[idx] = true
				if onProgress != nil {
					onProgress(out[idx])
				}
			}
		}()
	}

	for i := range chunk {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	if proc.IsRunning() {
		_ = proc.Stop()
	}
	_ = os.Remove(cfgPath)

	if ctx.Err() != nil {
		checked := make([]model.OutboundSubNode, 0, len(out))
		for i, n := range out {
			if probed[i] {
				checked = append(checked, n)
			}
		}
		return checked
	}
	return out
}

func (s *OutboundSubService) bisectChunk(ctx context.Context, chunk []model.OutboundSubNode, mode, testURL string, speedMB int, onProgress func(model.OutboundSubNode)) []model.OutboundSubNode {
	if len(chunk) <= 1 || ctx.Err() != nil {
		return nil
	}
	mid := len(chunk) / 2
	left := s.runNodeSliceChunk(ctx, chunk[:mid], mode, testURL, speedMB, onProgress)
	if ctx.Err() != nil {
		return left
	}
	right := s.runNodeSliceChunk(ctx, chunk[mid:], mode, testURL, speedMB, onProgress)
	return append(left, right...)
}

func (s *OutboundSubService) markChunkError(chunk []model.OutboundSubNode, mode, errMsg string, onProgress func(model.OutboundSubNode)) []model.OutboundSubNode {
	now := time.Now().UnixMilli()
	out := make([]model.OutboundSubNode, len(chunk))
	for i, n := range chunk {
		n.LastError = errMsg
		n.LastCheckedAt = now
		switch mode {
		case subTestModeScan:
			n.ScanDelay = -1
		case subTestModeSpeed:
			n.DownloadMbps = -1
			n.UploadMbps = -1
		default:
			n.UrlTestDelay = -1
			n.UrlTestCode = 0
		}
		persistNodeResult(&n, mode)
		out[i] = n
		if onProgress != nil {
			onProgress(n)
		}
	}
	return out
}

func newSocksHTTPClient(proxyPort int, timeout time.Duration) (*http.Client, error) {
	proxyURL, err := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", proxyPort))
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			DialContext: (&net.Dialer{
				Timeout:   5 * time.Second,
				KeepAlive: 15 * time.Second,
			}).DialContext,
			ResponseHeaderTimeout: 10 * time.Second,
			MaxIdleConns:          2,
			IdleConnTimeout:       15 * time.Second,
			DisableCompression:    true,
		},
	}, nil
}

func probeAndPersistNode(ctx context.Context, node *model.OutboundSubNode, proxyPort int, mode, testURL string, speedMB int) {
	now := time.Now().UnixMilli()
	node.LastCheckedAt = now

	if mode == subTestModeScan {
		client, err := newSocksHTTPClient(proxyPort, 8*time.Second)
		if err != nil {
			node.ScanDelay = -1
			node.LastError = err.Error()
			persistNodeResult(node, mode)
			return
		}
		defer client.CloseIdleConnections()

		delay, exitInfo, scanErr := runProxyScanProbe(ctx, client)
		if scanErr != nil {
			node.ScanDelay = -1
			node.LastError = scanErr.Error()
			persistNodeResult(node, mode)
			return
		}
		if delay < 1 {
			delay = 1
		}
		node.ScanDelay = delay
		node.LastError = ""
		exitIP := exitInfo.IPv4
		if exitIP == "" {
			exitIP = exitInfo.IPv6
		}
		if exitIP != "" {
			node.ExitIP = exitIP
			meta := LookupExitIPMeta(exitIP)
			if exitInfo.CountryCode != "" {
				node.CountryCode = exitInfo.CountryCode
			} else if meta.CountryCode != "" {
				node.CountryCode = meta.CountryCode
			}
			node.Datacenter = meta.Datacenter
			node.Asn = meta.Asn
		} else if exitInfo.CountryCode != "" {
			node.CountryCode = exitInfo.CountryCode
		}
		persistNodeResult(node, mode)
		return
	}

	if mode == subTestModeSpeed {
		// Keep client Timeout unset because body transfers are bounded explicitly by
		// ResponseHeaderTimeout (10s) and speedTestMaxPhaseTime per phase.
		client, err := newSocksHTTPClient(proxyPort, 0)
		if err != nil {
			node.DownloadMbps = -1
			node.UploadMbps = -1
			node.LastError = err.Error()
			persistNodeResult(node, mode)
			return
		}
		defer client.CloseIdleConnections()

		maxBytes := int64(normalizeSpeedMB(speedMB)) << 20
		dlURL := fmt.Sprintf(defaultSpeedDownloadFn, maxBytes)
		dlMbps, ulMbps, speedErr := runProxySpeedProbe(ctx, client, dlURL, defaultSpeedUploadURL, maxBytes)
		node.DownloadMbps = dlMbps
		node.UploadMbps = ulMbps
		if speedErr != nil {
			node.LastError = speedErr.Error()
		} else {
			node.LastError = ""
		}
		persistNodeResult(node, mode)
		return
	}

	// mode == subTestModeUrlTest
	client, err := newSocksHTTPClient(proxyPort, 10*time.Second)
	if err != nil {
		node.UrlTestDelay = -1
		node.UrlTestCode = 0
		node.LastError = err.Error()
		persistNodeResult(node, mode)
		return
	}
	defer client.CloseIdleConnections()

	delay, statusCode, urlErr := runContextURLTest(ctx, client, testURL)
	if urlErr != nil {
		node.UrlTestDelay = -1
		node.UrlTestCode = 0
		node.LastError = urlErr.Error()
		persistNodeResult(node, mode)
		return
	}
	if delay < 1 {
		delay = 1
	}
	node.UrlTestDelay = delay
	node.UrlTestCode = statusCode
	node.LastError = ""
	persistNodeResult(node, mode)
}

func runProxyScanProbe(ctx context.Context, client *http.Client) (int64, ExitInfo, error) {
	var lastErr error
	for _, endpoint := range cfTraceEndpoints {
		if ctx.Err() != nil {
			return 0, ExitInfo{}, ctx.Err()
		}
		start := time.Now()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			lastErr = err
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
		resp.Body.Close()
		elapsed := time.Since(start).Milliseconds()
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("HTTP %d from trace probe", resp.StatusCode)
			continue
		}
		if readErr != nil {
			lastErr = readErr
			continue
		}
		var ip, loc string
		for _, line := range strings.Split(string(body), "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok {
				continue
			}
			switch k {
			case "ip":
				ip = strings.TrimSpace(v)
			case "loc":
				loc = strings.ToUpper(strings.TrimSpace(v))
			}
		}
		if ip == "" && loc == "" {
			lastErr = errors.New("empty trace response")
			continue
		}
		info := ExitInfo{CountryCode: loc}
		if strings.Contains(ip, ":") {
			info.IPv6 = ip
		} else {
			info.IPv4 = ip
		}
		return elapsed, info, nil
	}
	if lastErr == nil {
		lastErr = errors.New("trace probe failed")
	}
	return 0, ExitInfo{}, lastErr
}

func runContextURLTest(ctx context.Context, client *http.Client, testURL string) (int64, int, error) {
	warmReq, err := http.NewRequestWithContext(ctx, http.MethodGet, testURL, nil)
	if err != nil {
		return 0, 0, err
	}
	warmResp, err := client.Do(warmReq)
	if err != nil {
		return 0, 0, fmt.Errorf("request failed: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(warmResp.Body, 64<<10))
	warmResp.Body.Close()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, testURL, nil)
	if err != nil {
		return 0, 0, err
	}
	start := time.Now()
	resp, err := client.Do(req)
	delay := time.Since(start).Milliseconds()
	if err != nil {
		return 0, 0, fmt.Errorf("request failed: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	return delay, resp.StatusCode, nil
}

func calcMbps(totalBytes int64, elapsed time.Duration) float64 {
	if totalBytes <= 0 {
		return -1
	}
	secs := elapsed.Seconds()
	if secs <= 0.001 {
		secs = 0.001
	}
	mbps := (float64(totalBytes) * 8.0) / secs / 1_000_000.0
	rounded := math.Round(mbps*100) / 100
	if rounded < 0.01 {
		return 0.01
	}
	return rounded
}

func measureDownloadMbps(ctx context.Context, client *http.Client, downloadURL string, maxBytes int64) (float64, error) {
	phaseCtx, cancel := context.WithTimeout(ctx, speedTestMaxPhaseTime+10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(phaseCtx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return -1, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return -1, fmt.Errorf("download failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return -1, fmt.Errorf("download HTTP %d", resp.StatusCode)
	}

	buf := make([]byte, 32*1024)
	var firstBytes int64
	n0, err0 := resp.Body.Read(buf)
	if n0 > 0 {
		firstBytes = int64(n0)
	}
	if err0 != nil && err0 != io.EOF {
		if firstBytes > 0 {
			return calcMbps(firstBytes, 10*time.Millisecond), nil
		}
		return -1, fmt.Errorf("download read: %w", err0)
	}

	// Exclude handshake/TTFB by timing from immediately after the first chunk.
	bodyStart := time.Now()
	totalBytes := firstBytes
	timedBytes := int64(0)
	if err0 != io.EOF {
		for totalBytes < maxBytes {
			if ctx.Err() != nil {
				return -1, ctx.Err()
			}
			if time.Since(bodyStart) >= speedTestMaxPhaseTime {
				break
			}
			toRead := len(buf)
			if rem := maxBytes - totalBytes; rem < int64(toRead) {
				toRead = int(rem)
			}
			n, rerr := resp.Body.Read(buf[:toRead])
			if n > 0 {
				totalBytes += int64(n)
				timedBytes += int64(n)
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				if timedBytes > 0 {
					return calcMbps(timedBytes, time.Since(bodyStart)), nil
				}
				return -1, fmt.Errorf("download stream: %w", rerr)
			}
		}
	}

	elapsed := time.Since(bodyStart)
	if timedBytes > 0 {
		return calcMbps(timedBytes, elapsed), nil
	}
	if totalBytes > 0 {
		return calcMbps(totalBytes, 10*time.Millisecond), nil
	}
	return -1, errors.New("download returned 0 bytes")
}

type boundedUploadReader struct {
	ctx       context.Context
	remaining int64
	deadline  time.Time
	started   bool
	startTime time.Time
	bytesSent int64
}

func (r *boundedUploadReader) Read(p []byte) (int, error) {
	if r.ctx.Err() != nil {
		return 0, r.ctx.Err()
	}
	if !r.started {
		r.started = true
		r.startTime = time.Now()
		r.deadline = r.startTime.Add(speedTestMaxPhaseTime)
	}
	if r.remaining <= 0 || time.Now().After(r.deadline) {
		return 0, io.EOF
	}
	n := len(p)
	if int64(n) > r.remaining {
		n = int(r.remaining)
	}
	for i := 0; i < n; i++ {
		p[i] = '0'
	}
	r.remaining -= int64(n)
	r.bytesSent += int64(n)
	return n, nil
}

func measureUploadMbps(ctx context.Context, client *http.Client, uploadURL string, maxBytes int64) (float64, error) {
	phaseCtx, cancel := context.WithTimeout(ctx, speedTestMaxPhaseTime+10*time.Second)
	defer cancel()

	reader := &boundedUploadReader{
		ctx:       phaseCtx,
		remaining: maxBytes,
	}
	req, err := http.NewRequestWithContext(phaseCtx, http.MethodPost, uploadURL, reader)
	if err != nil {
		return -1, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	// Leave ContentLength = -1 so chunked upload completes cleanly with HTTP 200 if stopped at speedTestMaxPhaseTime.

	resp, err := client.Do(req)
	doneAt := time.Now()
	if err != nil {
		return -1, fmt.Errorf("upload failed: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return -1, fmt.Errorf("upload HTTP %d", resp.StatusCode)
	}
	if !reader.started || reader.bytesSent <= 0 {
		return -1, errors.New("upload sent 0 bytes")
	}
	return calcMbps(reader.bytesSent, doneAt.Sub(reader.startTime)), nil
}

func runProxySpeedProbe(ctx context.Context, client *http.Client, downloadURL, uploadURL string, maxBytes int64) (float64, float64, error) {
	dlMbps, dlErr := measureDownloadMbps(ctx, client, downloadURL, maxBytes)
	if ctx.Err() != nil {
		return -1, -1, ctx.Err()
	}
	ulMbps, ulErr := measureUploadMbps(ctx, client, uploadURL, maxBytes)

	if dlErr != nil && ulErr != nil {
		return -1, -1, dlErr
	}
	if dlErr != nil {
		return -1, ulMbps, dlErr
	}
	if ulErr != nil {
		return dlMbps, -1, ulErr
	}
	return dlMbps, ulMbps, nil
}

func persistNodeResult(node *model.OutboundSubNode, mode string) {
	db := database.GetDB()
	if db == nil {
		return
	}
	updates := map[string]any{
		"last_error":      node.LastError,
		"last_checked_at": node.LastCheckedAt,
	}
	switch mode {
	case subTestModeScan:
		updates["scan_delay"] = node.ScanDelay
		updates["exit_ip"] = node.ExitIP
		updates["country_code"] = node.CountryCode
		updates["datacenter"] = node.Datacenter
		updates["asn"] = node.Asn
	case subTestModeSpeed:
		updates["download_mbps"] = node.DownloadMbps
		updates["upload_mbps"] = node.UploadMbps
	default:
		updates["url_test_delay"] = node.UrlTestDelay
		updates["url_test_code"] = node.UrlTestCode
	}
	subDBWriteMu.Lock()
	defer subDBWriteMu.Unlock()
	if err := db.Model(&model.OutboundSubNode{}).Where("id = ?", node.Id).Updates(updates).Error; err != nil {
		logger.Warning("outbound sub: persist test result failed:", err)
	}
}
