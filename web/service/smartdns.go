package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/xray"
	"gorm.io/gorm"
)

// ErrSmartDnsIpLimitReached is returned when a subscriber tries to register a
// new client IP while already at limitIp and the inbound's strategy is "reject".
var ErrSmartDnsIpLimitReached = errors.New("smartdns_ip_limit_reached")

// SmartDnsService manages the built-in SmartDNS Gateway protocol (DNS/DoT/DoH
// control-plane + Xray dokodemo-door + nftables TPROXY data-plane).
type SmartDnsService struct {
	inboundService InboundService
}

type smartDnsExternalProxy struct {
	Dest   string `json:"dest"`
	Port   int    `json:"port"`
	Remark string `json:"remark"`
}

type smartDnsClient struct {
	ID             string `json:"id"`
	Email          string `json:"email"`
	Enable         bool   `json:"enable"`
	SubID          string `json:"subId"`
	LimitIP        int    `json:"limitIp"`
	SpeedLimitDown *int   `json:"speedLimitDown"`
	SpeedLimitUp   *int   `json:"speedLimitUp"`
}

type smartDnsSettings struct {
	DnsEnable       *bool                   `json:"dnsEnable"`
	DotEnable       *bool                   `json:"dotEnable"`
	DotPort         int                     `json:"dotPort"`
	DohEnable       *bool                   `json:"dohEnable"`
	DohPort         int                     `json:"dohPort"`
	DohTls          bool                    `json:"dohTls"`
	DohDomain       string                  `json:"dohDomain"`
	TlsUseFile      *bool                   `json:"tlsUseFile"`
	CertificateFile string                  `json:"certificateFile"`
	KeyFile         string                  `json:"keyFile"`
	Certificate     string                  `json:"certificate"`
	Key             string                  `json:"key"`
	ReplyIP         string                  `json:"replyIp"`
	Upstream        string                  `json:"upstream"`
	OutboundTag     string                  `json:"outboundTag"`
	Presets         []string                `json:"presets"`
	Domains         []string                `json:"domains"`
	BypassDomains   []string                `json:"bypassDomains"`
	ProxyPorts      []int                   `json:"proxyPorts"`
	AllowPublicDns  bool                    `json:"allowPublicDns"`
	AutoRegisterDoh *bool                   `json:"autoRegisterDoh"`
	IpTtlHours      *int                    `json:"ipTtlHours"`
	ExternalProxy   []smartDnsExternalProxy `json:"externalProxy"`
	Clients         []smartDnsClient        `json:"clients"`
}

func (s *smartDnsSettings) dnsOn() bool         { return s.DnsEnable == nil || *s.DnsEnable }
func (s *smartDnsSettings) dotOn() bool         { return s.DotEnable == nil || *s.DotEnable }
func (s *smartDnsSettings) dohOn() bool         { return s.DohEnable == nil || *s.DohEnable }
func (s *smartDnsSettings) tlsUsesFile() bool   { return s.TlsUseFile == nil || *s.TlsUseFile }
func (s *smartDnsSettings) autoRegDohOn() bool  { return s.AutoRegisterDoh == nil || *s.AutoRegisterDoh }
func (s *smartDnsSettings) effectiveTtlHours() int {
	if s.IpTtlHours == nil {
		return 24
	}
	if *s.IpTtlHours < 0 {
		return 0
	}
	return *s.IpTtlHours
}

func (s *smartDnsSettings) effectiveProxyPorts() []int {
	if len(s.ProxyPorts) == 0 {
		return []int{80, 443}
	}
	seen := map[int]bool{}
	var out []int
	for _, p := range s.ProxyPorts {
		if p >= 1 && p <= 65535 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return []int{80, 443}
	}
	sort.Ints(out)
	return out
}

// SmartDnsSubStatus is the view-model rendered on a subscriber's page and JSON endpoints.
type SmartDnsSubStatus struct {
	Enabled             bool                `json:"enabled"`
	CurrentIP           string              `json:"currentIp"`
	IsCurrentRegistered bool                `json:"isCurrentRegistered"`
	LimitIP             int                 `json:"limitIp"`
	Strategy            string              `json:"strategy"`
	PlainDns            []string            `json:"plainDns"`
	DotEndpoints        []string            `json:"dotEndpoints"`
	DohUrls             []string            `json:"dohUrls"`
	AutoUpdateUrl       string              `json:"autoUpdateUrl"`
	RegisteredIPs       []model.DnsClientIP `json:"registeredIps"`
}

// SmartDnsTproxyTarget describes one enabled inbound's live nftables steering targets.
type SmartDnsTproxyTarget struct {
	InboundId  int
	TproxyPort int
	ProxyPorts []int
	ClientIPs  []string
}

// SmartDnsRoutingTarget supplies Xray with per-inbound outbound and local-bypass domains.
type SmartDnsRoutingTarget struct {
	Tag          string
	OutboundTag  string
	LocalDomains []string
}

// parseUpstreams splits comma/whitespace-separated DNS servers and appends ":53" when missing.
func parseUpstreams(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	var out []string
	seen := map[string]bool{}
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(p); err != nil {
			p = net.JoinHostPort(strings.Trim(p, "[]"), "53")
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	return out
}

// GetSmartDnsInbounds returns all smartdns inbounds from the database.
func (s *SmartDnsService) GetSmartDnsInbounds() ([]*model.Inbound, error) {
	db := database.GetDB()
	if db == nil {
		return nil, nil
	}
	var inbounds []*model.Inbound
	if err := db.Model(&model.Inbound{}).Where("protocol = ?", model.SMARTDNS).Find(&inbounds).Error; err != nil {
		return nil, err
	}
	return inbounds, nil
}

func (s *SmartDnsService) parseSettings(inbound *model.Inbound) (*smartDnsSettings, error) {
	st := &smartDnsSettings{}
	if inbound != nil && strings.TrimSpace(inbound.Settings) != "" {
		if err := json.Unmarshal([]byte(inbound.Settings), st); err != nil {
			return nil, err
		}
	}
	if st.DotPort <= 0 {
		st.DotPort = 853
	}
	if st.DohPort <= 0 {
		st.DohPort = 8053
	}
	if strings.TrimSpace(st.Upstream) == "" {
		st.Upstream = "1.1.1.1:53,8.8.8.8:53"
	}
	return st, nil
}

// effectiveSmartDnsSettings parses inbound.Settings and applies any Core Settings override.
func (s *SmartDnsService) effectiveSmartDnsSettings(inbound *model.Inbound) (*smartDnsSettings, error) {
	st, err := s.parseSettings(inbound)
	if err != nil {
		return nil, err
	}
	if inbound == nil || inbound.Id == 0 {
		return st, nil
	}
	ov, ok := getCoreConfigOverrides()[coreConfigKey("smartdns", inbound.Id, smartDnsConfigFileName(inbound.Id))]
	if !ok {
		return st, nil
	}
	rendered := renderSmartDnsConfigFile(inbound, st)
	merged := mergeCoreConfig(rendered, ov.Mode, ov.Text)
	parsed, err := parseSmartDnsConfigText(merged, st)
	if err != nil {
		logger.Warningf("SmartDNS: invalid Core Settings override for inbound #%d, keeping stored settings: %v", inbound.Id, err)
		return st, nil
	}
	return parsed, nil
}

// GetTproxyPort returns the shared deterministic Xray dokodemo port formula.
func (s *SmartDnsService) GetTproxyPort(inbound *model.Inbound) int {
	return 12300 + inbound.Id
}

// GetDokodemoConfig builds the paired Xray dokodemo-door inbound for TPROXY'd HTTP/HTTPS/QUIC traffic.
func (s *SmartDnsService) GetDokodemoConfig(inbound *model.Inbound) *xray.InboundConfig {
	port := s.GetTproxyPort(inbound)
	settings := `{"network":"tcp,udp","followRedirect":true}`
	streamSettings := `{"sockopt":{"tproxy":"tproxy","mark":255}}`
	sniffing := `{"enabled":true,"destOverride":["http","tls","quic"]}`
	return &xray.InboundConfig{
		Listen:         json_util.RawMessage(`"0.0.0.0"`),
		Port:           port,
		Protocol:       "dokodemo-door",
		Settings:       json_util.RawMessage(settings),
		StreamSettings: json_util.RawMessage(streamSettings),
		Tag:            inbound.Tag,
		Sniffing:       json_util.RawMessage(sniffing),
	}
}

// InitSmartDns reconciles SmartDNS listeners, host TPROXY routing, and snapshot cache on startup.
func (s *SmartDnsService) InitSmartDns() {
	inbounds, err := s.GetSmartDnsInbounds()
	if err != nil {
		logger.Warning("SmartDNS: failed to load inbounds:", err)
		return
	}
	hasEnabled := false
	for _, in := range inbounds {
		if in.Enable {
			hasEnabled = true
			break
		}
	}
	smartDnsMgr.Reconcile(s, inbounds)
	smartDnsMgr.RefreshSnapshot()
	if hasEnabled {
		if err := s.SetupRouting(); err != nil {
			logger.Warning("SmartDNS: routing setup:", err)
		}
	}
}

// RestartServices reloads all SmartDNS listeners and snapshots from DB.
func (s *SmartDnsService) RestartServices() error {
	inbounds, err := s.GetSmartDnsInbounds()
	if err != nil {
		return err
	}
	smartDnsMgr.Reconcile(s, inbounds)
	smartDnsMgr.RefreshSnapshot()
	return nil
}

// StopServices closes all bound SmartDNS listeners.
func (s *SmartDnsService) StopServices() error {
	smartDnsMgr.StopAll()
	return nil
}

// AnyRunning reports whether at least one SmartDNS listener is currently bound.
func (s *SmartDnsService) AnyRunning() bool {
	return smartDnsMgr.AnyRunning()
}

// StatusDetail returns any listener bind warnings or errors for Core Settings.
func (s *SmartDnsService) StatusDetail() string {
	return smartDnsMgr.StatusDetail()
}

// Logs returns captured SmartDNS diagnostic lines for Core Settings -> Logs.
func (s *SmartDnsService) Logs() string {
	return smartDnsMgr.Logs()
}

var smartDnsNftSyncPending atomic.Bool
var smartDnsNftSyncMu sync.Mutex

// scheduleNftAndSpeedLimitSync triggers speedlimit sidecar invalidation and debounced nftables reload.
func (s *SmartDnsService) scheduleNftAndSpeedLimitSync(syncNow bool) {
	MarkSpeedLimitsDirty()
	if !commandExists("nft") {
		return
	}
	if syncNow {
		smartDnsNftSyncMu.Lock()
		defer smartDnsNftSyncMu.Unlock()
		_ = (&NftService{}).ApplyNftRules()
		return
	}
	if !smartDnsNftSyncPending.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer smartDnsNftSyncPending.Store(false)
		smartDnsNftSyncMu.Lock()
		defer smartDnsNftSyncMu.Unlock()
		_ = (&NftService{}).ApplyNftRules()
	}()
}

// SetupRouting ensures host IP forwarding, nf_tproxy_ipv4, fwmark table 100, and nftables rules exist.
func (s *SmartDnsService) SetupRouting() error {
	if !commandExists("nft") {
		return nil
	}
	_ = exec.Command("sysctl", "-w", "net.ipv4.ip_forward=1").Run()
	_ = exec.Command("modprobe", "nf_tproxy_ipv4").Run()
	ensureVpnPolicyRoute(func(name string, args ...string) error {
		return exec.Command(name, args...).Run()
	})
	smartDnsNftSyncMu.Lock()
	defer smartDnsNftSyncMu.Unlock()
	return (&NftService{}).ApplyNftRules()
}

func isInboundOperational(in *model.Inbound, nowMs int64) bool {
	if in == nil || !in.Enable {
		return false
	}
	if in.ExpiryTime > 0 && in.ExpiryTime <= nowMs {
		return false
	}
	if in.Total > 0 && in.Up+in.Down >= in.Total {
		return false
	}
	return true
}

func loadTrafficMap(db *gorm.DB) map[string]xray.ClientTraffic {
	out := map[string]xray.ClientTraffic{}
	if db == nil {
		return out
	}
	var rows []xray.ClientTraffic
	if err := db.Find(&rows).Error; err != nil {
		return out
	}
	for _, r := range rows {
		if k := accountKey(r.Email); k != "" {
			out[k] = r
		}
	}
	return out
}

func isClientOperational(c smartDnsClient, tr *xray.ClientTraffic, nowMs int64) bool {
	if !c.Enable || accountKey(c.Email) == "" {
		return false
	}
	if tr != nil {
		if !tr.Enable {
			return false
		}
		if tr.ExpiryTime > 0 && tr.ExpiryTime <= nowMs {
			return false
		}
		if tr.Total > 0 && tr.Up+tr.Down >= tr.Total {
			return false
		}
	}
	return true
}

func parseValidClientIPv4(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.Trim(s, "[]")
	ip := net.ParseIP(s)
	if ip == nil {
		return "", fmt.Errorf("invalid IP address %q", raw)
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return "", fmt.Errorf("SmartDNS requires an IPv4 address (got %q)", raw)
	}
	if ip4.IsUnspecified() || ip4.IsMulticast() {
		return "", fmt.Errorf("invalid client IPv4 %q", ip4.String())
	}
	return ip4.String(), nil
}

// RegisterClientIPBySubId registers clientIP onto active SmartDNS inbound(s) owned by subId.
func (s *SmartDnsService) RegisterClientIPBySubId(subId string, inboundIdFilter int, rawIP, source, userAgent string) ([]model.DnsClientIP, error) {
	subId = strings.TrimSpace(subId)
	if subId == "" {
		return nil, errors.New("empty subscription id")
	}
	db := database.GetDB()
	if db == nil {
		return nil, errors.New("database not initialized")
	}
	ip, err := parseValidClientIPv4(rawIP)
	if err != nil {
		return nil, err
	}
	inbounds, err := s.GetSmartDnsInbounds()
	if err != nil {
		return nil, err
	}
	nowMs := time.Now().UnixMilli()
	traffics := loadTrafficMap(db)

	type target struct {
		inbound  *model.Inbound
		client   smartDnsClient
		settings *smartDnsSettings
	}
	var targets []target
	for _, in := range inbounds {
		if inboundIdFilter > 0 && in.Id != inboundIdFilter {
			continue
		}
		if !isInboundOperational(in, nowMs) {
			continue
		}
		st, err := s.effectiveSmartDnsSettings(in)
		if err != nil {
			continue
		}
		for _, c := range st.Clients {
			if c.SubID != subId {
				continue
			}
			key := accountKey(c.Email)
			var trPtr *xray.ClientTraffic
			if tr, ok := traffics[key]; ok {
				trCopy := tr
				trPtr = &trCopy
			}
			if !isClientOperational(c, trPtr, nowMs) {
				continue
			}
			targets = append(targets, target{inbound: in, client: c, settings: st})
		}
	}
	if len(targets) == 0 {
		return nil, errors.New("no active SmartDNS subscription found")
	}

	// One public IP maps uniquely across SmartDNS inbounds, so register on the primary matching inbound.
	t := targets[0]
	rec, err := s.registerClientIPTx(db, t.inbound, t.settings, t.client, ip, source, userAgent, nowMs)
	if err != nil {
		return nil, err
	}
	return []model.DnsClientIP{*rec}, nil
}

// RegisterClientIPForAccount registers an IP for a known (inboundId, email), used by admin UI & DoH.
func (s *SmartDnsService) RegisterClientIPForAccount(inboundId int, email, rawIP, source, userAgent string) (*model.DnsClientIP, error) {
	db := database.GetDB()
	if db == nil {
		return nil, errors.New("database not initialized")
	}
	ip, err := parseValidClientIPv4(rawIP)
	if err != nil {
		return nil, err
	}
	var inbound model.Inbound
	if err := db.Where("id = ? AND protocol = ?", inboundId, model.SMARTDNS).First(&inbound).Error; err != nil {
		return nil, err
	}
	nowMs := time.Now().UnixMilli()
	if !isInboundOperational(&inbound, nowMs) {
		return nil, errors.New("SmartDNS inbound is disabled or expired")
	}
	st, err := s.effectiveSmartDnsSettings(&inbound)
	if err != nil {
		return nil, err
	}
	targetKey := accountKey(email)
	traffics := loadTrafficMap(db)
	for _, c := range st.Clients {
		if accountKey(c.Email) != targetKey {
			continue
		}
		var trPtr *xray.ClientTraffic
		if tr, ok := traffics[targetKey]; ok {
			trCopy := tr
			trPtr = &trCopy
		}
		if !isClientOperational(c, trPtr, nowMs) {
			return nil, errors.New("client account is disabled or expired")
		}
		return s.registerClientIPTx(db, &inbound, st, c, ip, source, userAgent, nowMs)
	}
	return nil, errors.New("client not found in SmartDNS inbound")
}

func (s *SmartDnsService) registerClientIPTx(
	db *gorm.DB,
	inbound *model.Inbound,
	st *smartDnsSettings,
	client smartDnsClient,
	ip, source, userAgent string,
	nowMs int64,
) (*model.DnsClientIP, error) {
	ttlHours := st.effectiveTtlHours()
	var expiresAt int64
	if ttlHours > 0 {
		expiresAt = nowMs + int64(ttlHours)*3600*1000
	}
	ua := strings.TrimSpace(userAgent)
	if len(ua) > 160 {
		ua = ua[:160]
	}

	var saved model.DnsClientIP
	var evictedIPs []string
	alreadyActive := false

	err := db.Transaction(func(tx *gorm.DB) error {
		tx.Where("expires_at > 0 AND expires_at <= ?", nowMs).Delete(&model.DnsClientIP{})

		var existing model.DnsClientIP
		findErr := tx.Where("ip = ?", ip).First(&existing).Error
		if findErr == nil {
			if existing.InboundId == inbound.Id && accountKey(existing.Email) == accountKey(client.Email) {
				existing.LastSeenAt = nowMs
				existing.UpdatedAt = nowMs
				existing.ExpiresAt = expiresAt
				if source != "" {
					existing.Source = source
				}
				if ua != "" {
					existing.UserAgent = ua
				}
				if err := tx.Save(&existing).Error; err != nil {
					return err
				}
				saved = existing
				alreadyActive = true
				return nil
			}
			// Reassign public IP away from any prior holder (shared NAT transition).
			evictedIPs = append(evictedIPs, existing.IP)
			if err := tx.Delete(&existing).Error; err != nil {
				return err
			}
		}

		var mine []model.DnsClientIP
		if err := tx.Where("inbound_id = ? AND LOWER(TRIM(email)) = ?", inbound.Id, accountKey(client.Email)).
			Order("last_seen_at ASC, id ASC").
			Find(&mine).Error; err != nil {
			return err
		}

		limit := resolveIPLimit(inbound, speedLimitClient{email: client.Email, ipLimit: client.LimitIP})
		if limit > 0 && len(mine) >= limit {
			if normIPLimitStrategy(inbound) == ipLimitStrategyReject {
				return ErrSmartDnsIpLimitReached
			}
			toDrop := len(mine) - limit + 1
			for i := 0; i < toDrop && i < len(mine); i++ {
				evictedIPs = append(evictedIPs, mine[i].IP)
				if err := tx.Delete(&mine[i]).Error; err != nil {
					return err
				}
			}
		}

		saved = model.DnsClientIP{
			InboundId:  inbound.Id,
			Email:      client.Email,
			IP:         ip,
			Source:     source,
			UserAgent:  ua,
			CreatedAt:  nowMs,
			UpdatedAt:  nowMs,
			LastSeenAt: nowMs,
			ExpiresAt:  expiresAt,
		}
		return tx.Create(&saved).Error
	})
	if err != nil {
		return nil, err
	}

	if commandExists("nft") && len(evictedIPs) > 0 {
		nft := &NftService{}
		for _, oldIP := range evictedIPs {
			nft.ReadAndResetClientCounters("smartdns", oldIP)
			_ = nft.RemoveClientAccounting("smartdns", oldIP)
		}
	}

	smartDnsMgr.RefreshSnapshot()
	if !alreadyActive || len(evictedIPs) > 0 {
		s.scheduleNftAndSpeedLimitSync(false)
		s.notifyXrayIfUserRuleTargets(client.Email)
		smartDnsMgr.AddLog(fmt.Sprintf("registered IP %s for %s (inbound #%d, source=%s)", ip, client.Email, inbound.Id, source))
	}
	return &saved, nil
}

func (s *SmartDnsService) notifyXrayIfUserRuleTargets(email string) {
	target := accountKey(email)
	if target == "" {
		return
	}
	var settingSvc SettingService
	tpl, err := settingSvc.GetXrayConfigTemplate()
	if err != nil || tpl == "" {
		return
	}
	if strings.Contains(strings.ToLower(tpl), target) {
		(&XrayService{}).SetToNeedRestart()
	}
}

// RemoveClientIPBySubId removes one registered IP owned by the subId account.
func (s *SmartDnsService) RemoveClientIPBySubId(subId, rawIP string) error {
	subId = strings.TrimSpace(subId)
	ip, err := parseValidClientIPv4(rawIP)
	if err != nil {
		return err
	}
	db := database.GetDB()
	if db == nil {
		return errors.New("database not initialized")
	}
	inbounds, err := s.GetSmartDnsInbounds()
	if err != nil {
		return err
	}
	emails := map[string]bool{}
	for _, in := range inbounds {
		st, err := s.parseSettings(in)
		if err != nil {
			continue
		}
		for _, c := range st.Clients {
			if c.SubID == subId {
				emails[accountKey(c.Email)] = true
			}
		}
	}
	if len(emails) == 0 {
		return errors.New("subscription not found")
	}

	var rec model.DnsClientIP
	if err := db.Where("ip = ?", ip).First(&rec).Error; err != nil {
		return err
	}
	if !emails[accountKey(rec.Email)] {
		return errors.New("IP does not belong to this subscription")
	}
	if err := db.Delete(&rec).Error; err != nil {
		return err
	}
	if commandExists("nft") {
		nft := &NftService{}
		nft.ReadAndResetClientCounters("smartdns", rec.IP)
		_ = nft.RemoveClientAccounting("smartdns", rec.IP)
	}
	smartDnsMgr.RefreshSnapshot()
	s.scheduleNftAndSpeedLimitSync(false)
	smartDnsMgr.AddLog(fmt.Sprintf("removed IP %s for %s (subscription)", rec.IP, rec.Email))
	return nil
}

// AdminListClientIPs lists active DnsClientIP rows filtered by inboundId and optional email.
func (s *SmartDnsService) AdminListClientIPs(inboundId int, email string) ([]model.DnsClientIP, error) {
	db := database.GetDB()
	if db == nil {
		return nil, nil
	}
	q := db.Model(&model.DnsClientIP{})
	if inboundId > 0 {
		q = q.Where("inbound_id = ?", inboundId)
	}
	if k := accountKey(email); k != "" {
		q = q.Where("LOWER(TRIM(email)) = ?", k)
	}
	var rows []model.DnsClientIP
	err := q.Order("last_seen_at DESC, id DESC").Find(&rows).Error
	return rows, err
}

// AdminDeleteClientIP removes one DnsClientIP entry by primary key.
func (s *SmartDnsService) AdminDeleteClientIP(id int) error {
	db := database.GetDB()
	if db == nil {
		return nil
	}
	var rec model.DnsClientIP
	if err := db.Where("id = ?", id).First(&rec).Error; err != nil {
		return err
	}
	if err := db.Delete(&rec).Error; err != nil {
		return err
	}
	if commandExists("nft") {
		nft := &NftService{}
		nft.ReadAndResetClientCounters("smartdns", rec.IP)
		_ = nft.RemoveClientAccounting("smartdns", rec.IP)
	}
	smartDnsMgr.RefreshSnapshot()
	s.scheduleNftAndSpeedLimitSync(false)
	return nil
}

// GetSubDnsStatus builds the subscriber's SmartDNS dashboard payload and connection endpoints.
func (s *SmartDnsService) GetSubDnsStatus(subId, currentIP, requestHost, scheme, hostWithPort, subPath string) (*SmartDnsSubStatus, error) {
	subId = strings.TrimSpace(subId)
	if subId == "" {
		return nil, nil
	}
	db := database.GetDB()
	if db == nil {
		return nil, nil
	}
	inbounds, err := s.GetSmartDnsInbounds()
	if err != nil || len(inbounds) == 0 {
		return nil, nil
	}
	nowMs := time.Now().UnixMilli()
	traffics := loadTrafficMap(db)

	type match struct {
		inbound  *model.Inbound
		client   smartDnsClient
		settings *smartDnsSettings
	}
	var matched []match
	for _, in := range inbounds {
		if !isInboundOperational(in, nowMs) {
			continue
		}
		st, err := s.effectiveSmartDnsSettings(in)
		if err != nil {
			continue
		}
		for _, c := range st.Clients {
			if c.SubID != subId {
				continue
			}
			key := accountKey(c.Email)
			var trPtr *xray.ClientTraffic
			if tr, ok := traffics[key]; ok {
				trCopy := tr
				trPtr = &trCopy
			}
			if !isClientOperational(c, trPtr, nowMs) {
				continue
			}
			matched = append(matched, match{inbound: in, client: c, settings: st})
		}
	}
	if len(matched) == 0 {
		return nil, nil
	}

	m := matched[0]
	var ips []model.DnsClientIP
	_ = db.Where("inbound_id = ? AND LOWER(TRIM(email)) = ? AND (expires_at = 0 OR expires_at > ?)",
		m.inbound.Id, accountKey(m.client.Email), nowMs).
		Order("last_seen_at DESC").Find(&ips).Error

	cleanCur, _ := parseValidClientIPv4(currentIP)
	isCurReg := false
	for _, row := range ips {
		if row.IP == cleanCur {
			isCurReg = true
			break
		}
	}

	plainDns := []string{}
	dotEndpoints := []string{}
	dohUrls := []string{}

	defaultHost := strings.TrimSpace(requestHost)
	if !listenIsWildcard(m.inbound.Listen) {
		defaultHost = strings.TrimSpace(m.inbound.Listen)
	}
	if m.settings.dnsOn() {
		if len(m.settings.ExternalProxy) > 0 {
			for _, ep := range m.settings.ExternalProxy {
				h := strings.TrimSpace(ep.Dest)
				if h == "" {
					h = defaultHost
				}
				p := ep.Port
				if p <= 0 {
					p = m.inbound.Port
				}
				if p == 53 {
					plainDns = append(plainDns, h)
				} else {
					plainDns = append(plainDns, fmt.Sprintf("%s:%d", h, p))
				}
			}
		} else {
			if m.inbound.Port == 53 {
				plainDns = append(plainDns, defaultHost)
			} else {
				plainDns = append(plainDns, fmt.Sprintf("%s:%d", defaultHost, m.inbound.Port))
			}
		}
	}

	dotHost := strings.TrimSpace(m.settings.DohDomain)
	if dotHost == "" && len(m.settings.ExternalProxy) > 0 && strings.TrimSpace(m.settings.ExternalProxy[0].Dest) != "" {
		dotHost = strings.TrimSpace(m.settings.ExternalProxy[0].Dest)
	}
	if dotHost == "" {
		dotHost = defaultHost
	}
	if m.settings.dotOn() && m.settings.DotPort > 0 && dotHost != "" {
		if m.settings.DotPort == 853 {
			dotEndpoints = append(dotEndpoints, dotHost)
		} else {
			dotEndpoints = append(dotEndpoints, fmt.Sprintf("%s:%d", dotHost, m.settings.DotPort))
		}
	}
	if m.settings.dohOn() {
		if d := strings.TrimSpace(m.settings.DohDomain); d != "" {
			dohUrls = append(dohUrls, fmt.Sprintf("https://%s/dns-query/%s", d, subId))
		} else if len(m.settings.ExternalProxy) > 0 && strings.TrimSpace(m.settings.ExternalProxy[0].Dest) != "" {
			ep := m.settings.ExternalProxy[0]
			if ep.Port > 0 && ep.Port != 443 && ep.Port != 53 {
				dohUrls = append(dohUrls, fmt.Sprintf("https://%s:%d/dns-query/%s", strings.TrimSpace(ep.Dest), ep.Port, subId))
			} else {
				dohUrls = append(dohUrls, fmt.Sprintf("https://%s/dns-query/%s", strings.TrimSpace(ep.Dest), subId))
			}
		} else if m.settings.DohTls && m.settings.DohPort > 0 && defaultHost != "" {
			dohUrls = append(dohUrls, fmt.Sprintf("https://%s:%d/dns-query/%s", defaultHost, m.settings.DohPort, subId))
		}
	}

	trimmedSubPath := "/" + strings.Trim(subPath, "/")
	if trimmedSubPath == "/" {
		trimmedSubPath = ""
	}
	autoUpdateUrl := fmt.Sprintf("%s://%s%s/%s/dns/update", scheme, hostWithPort, trimmedSubPath, subId)

	return &SmartDnsSubStatus{
		Enabled:             true,
		CurrentIP:           cleanCur,
		IsCurrentRegistered: isCurReg,
		LimitIP:             resolveIPLimit(m.inbound, speedLimitClient{email: m.client.Email, ipLimit: m.client.LimitIP}),
		Strategy:            normIPLimitStrategy(m.inbound),
		PlainDns:            plainDns,
		DotEndpoints:        dotEndpoints,
		DohUrls:             dohUrls,
		AutoUpdateUrl:       autoUpdateUrl,
		RegisteredIPs:       ips,
	}, nil
}

// EnforceExpiredAndDisabled prunes expired IPs and IPs for disabled/exhausted accounts or inbounds.
func (s *SmartDnsService) EnforceExpiredAndDisabled() {
	smartDnsMgr.FlushPendingLastSeen()

	db := database.GetDB()
	if db == nil {
		return
	}
	inbounds, err := s.GetSmartDnsInbounds()
	if err != nil {
		return
	}
	nowMs := time.Now().UnixMilli()
	traffics := loadTrafficMap(db)

	activeInboundClients := map[int]map[string]bool{}
	for _, in := range inbounds {
		if !isInboundOperational(in, nowMs) {
			continue
		}
		st, err := s.parseSettings(in)
		if err != nil {
			continue
		}
		allowed := map[string]bool{}
		for _, c := range st.Clients {
			key := accountKey(c.Email)
			var trPtr *xray.ClientTraffic
			if tr, ok := traffics[key]; ok {
				trCopy := tr
				trPtr = &trCopy
			}
			if isClientOperational(c, trPtr, nowMs) {
				allowed[key] = true
			}
		}
		activeInboundClients[in.Id] = allowed
	}

	var rows []model.DnsClientIP
	if err := db.Find(&rows).Error; err != nil || len(rows) == 0 {
		return
	}

	var dropIds []int
	var dropIPs []string
	for _, row := range rows {
		expired := row.ExpiresAt > 0 && row.ExpiresAt <= nowMs
		allowedSet := activeInboundClients[row.InboundId]
		activeClient := allowedSet != nil && allowedSet[accountKey(row.Email)]
		if expired || !activeClient {
			dropIds = append(dropIds, row.Id)
			dropIPs = append(dropIPs, row.IP)
		}
	}
	if len(dropIds) == 0 {
		return
	}
	if err := db.Where("id IN ?", dropIds).Delete(&model.DnsClientIP{}).Error; err != nil {
		logger.Warning("SmartDNS: failed pruning expired/disabled client IPs:", err)
		return
	}
	if commandExists("nft") {
		nft := &NftService{}
		for _, ip := range dropIPs {
			nft.ReadAndResetClientCounters("smartdns", ip)
			_ = nft.RemoveClientAccounting("smartdns", ip)
		}
	}
	smartDnsMgr.RefreshSnapshot()
	s.scheduleNftAndSpeedLimitSync(false)
	smartDnsMgr.AddLog(fmt.Sprintf("pruned %d expired/disabled client IP(s)", len(dropIds)))
}

// GetActiveSessionsForTraffic returns (ip->email, ip->inboundId) for active SmartDNS IPs.
func (s *SmartDnsService) GetActiveSessionsForTraffic() (map[string]string, map[string]int) {
	byEmail := map[string]string{}
	byInbound := map[string]int{}
	db := database.GetDB()
	if db == nil {
		return byEmail, byInbound
	}
	nowMs := time.Now().UnixMilli()
	var rows []model.DnsClientIP
	if err := db.Where("expires_at = 0 OR expires_at > ?", nowMs).Find(&rows).Error; err != nil {
		return byEmail, byInbound
	}
	inbounds, _ := s.GetSmartDnsInbounds()
	op := map[int]bool{}
	for _, in := range inbounds {
		if isInboundOperational(in, nowMs) {
			op[in.Id] = true
		}
	}
	for _, r := range rows {
		if op[r.InboundId] {
			byEmail[r.IP] = r.Email
			byInbound[r.IP] = r.InboundId
		}
	}
	return byEmail, byInbound
}

// BuildSmartDnsEmailToIPMap maps active account emails to their registered public IPv4s.
func BuildSmartDnsEmailToIPMap() map[string][]string {
	out := map[string][]string{}
	db := database.GetDB()
	if db == nil {
		return out
	}
	svc := &SmartDnsService{}
	inbounds, err := svc.GetSmartDnsInbounds()
	if err != nil || len(inbounds) == 0 {
		return out
	}
	nowMs := time.Now().UnixMilli()
	enabledIn := map[int]bool{}
	for _, in := range inbounds {
		if isInboundOperational(in, nowMs) {
			enabledIn[in.Id] = true
		}
	}
	if len(enabledIn) == 0 {
		return out
	}
	var rows []model.DnsClientIP
	if err := db.Where("expires_at = 0 OR expires_at > ?", nowMs).Find(&rows).Error; err != nil {
		return out
	}
	for _, r := range rows {
		if enabledIn[r.InboundId] && strings.TrimSpace(r.Email) != "" && strings.TrimSpace(r.IP) != "" {
			out[r.Email] = append(out[r.Email], r.IP)
		}
	}
	return out
}

// ActiveTproxyTargets returns TPROXY port, proxy ports, and authorized client IPs for nftables.go.
func (s *SmartDnsService) ActiveTproxyTargets() ([]SmartDnsTproxyTarget, error) {
	inbounds, err := s.GetSmartDnsInbounds()
	if err != nil || len(inbounds) == 0 {
		return nil, err
	}
	db := database.GetDB()
	nowMs := time.Now().UnixMilli()
	rowsByIn := map[int][]string{}
	if db != nil {
		var rows []model.DnsClientIP
		if err := db.Where("expires_at = 0 OR expires_at > ?", nowMs).Find(&rows).Error; err == nil {
			for _, r := range rows {
				rowsByIn[r.InboundId] = append(rowsByIn[r.InboundId], r.IP)
			}
		}
	}
	var out []SmartDnsTproxyTarget
	for _, in := range inbounds {
		if !isInboundOperational(in, nowMs) {
			continue
		}
		st, err := s.effectiveSmartDnsSettings(in)
		if err != nil {
			continue
		}
		ips := rowsByIn[in.Id]
		sort.Strings(ips)
		out = append(out, SmartDnsTproxyTarget{
			InboundId:  in.Id,
			TproxyPort: s.GetTproxyPort(in),
			ProxyPorts: st.effectiveProxyPorts(),
			ClientIPs:  ips,
		})
	}
	return out, nil
}

// RoutingTargets returns local-bypass domains and default outbound tags for enabled SmartDNS inbounds.
func (s *SmartDnsService) RoutingTargets() []SmartDnsRoutingTarget {
	inbounds, err := s.GetSmartDnsInbounds()
	if err != nil {
		return nil
	}
	nowMs := time.Now().UnixMilli()
	var out []SmartDnsRoutingTarget
	for _, in := range inbounds {
		if !isInboundOperational(in, nowMs) {
			continue
		}
		st, err := s.effectiveSmartDnsSettings(in)
		if err != nil {
			continue
		}
		var locals []string
		if d := normalizeDomainToken(st.DohDomain); d != "" {
			locals = append(locals, "full:"+d)
		}
		for _, raw := range st.BypassDomains {
			for _, tok := range splitDomainRuleLines(raw) {
				tok = strings.TrimSpace(tok)
				if tok != "" {
					locals = append(locals, tok)
				}
			}
		}
		out = append(out, SmartDnsRoutingTarget{
			Tag:          in.Tag,
			OutboundTag:  strings.TrimSpace(st.OutboundTag),
			LocalDomains: locals,
		})
	}
	return out
}
