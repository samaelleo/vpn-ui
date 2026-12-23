package service

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// HttpsProxyService manages the HTTPS Proxy protocol, an in-binary Go TLS HTTP/1.1
// CONNECT proxy gateway (no bundled daemon, no kernel module, no nftables, no
// per-client tunnel IP).
//
// HTTPS Proxy follows the same relay shape as SSH and MTProto: a client authenticates
// with Proxy-Authorization: Basic against the panel DB (live lookup, zero Xray restart
// needed for add/edit/disable) and egresses through Xray via a paired loopback socks
// inbound (RFC 1929 username = account email), so per-inbound and per-user routing
// rules resolve natively. Because the server owns every net.Conn in-process, it
// enforces User Limit (both accept-evict-oldest and reject strategies) and counts
// exact per-(inboundId, email) uplink/downlink bytes on every io.Copy chunk.
//
// All live state (listeners, session table, byte counters) lives in the package-level
// httpsProxyMgr singleton, NOT on this struct, because the traffic job drives a
// zero-value HttpsProxyService copy.
type HttpsProxyService struct {
	inboundService InboundService
}

// httpsProxySettings is the HTTPS Proxy slice of an inbound's Settings JSON.
type httpsProxySettings struct {
	UserLimit         *int   `json:"userLimit"`
	UserLimitStrategy string `json:"userLimitStrategy"` // "accept" (default) or "reject"

	TlsUseFile      *bool  `json:"tlsUseFile"`
	CertificateFile string `json:"certificateFile"`
	KeyFile         string `json:"keyFile"`
	Certificate     string `json:"certificate"`
	Key             string `json:"key"`

	// DecoyFallback returns a generic 200 OK HTML page instead of 407 when
	// Proxy-Authorization is missing. Leave false (default) so standard browsers
	// and curl perform the Basic auth challenge automatically.
	DecoyFallback bool `json:"decoyFallback"`

	ExternalProxy []httpsProxyExternalProxy `json:"externalProxy"`
	Clients       []httpsProxyClient        `json:"clients"`
}

func (s *httpsProxySettings) tlsUsesFile() bool {
	if s == nil || s.TlsUseFile == nil {
		return true
	}
	return *s.TlsUseFile
}

type httpsProxyExternalProxy struct {
	Dest   string `json:"dest"`
	Port   int    `json:"port"`
	Remark string `json:"remark"`
}

type httpsProxyClient struct {
	ID                string `json:"id"`       // proxy login username
	Password          string `json:"password"` // proxy login password
	Email             string `json:"email"`    // routing + accounting identity
	Enable            bool   `json:"enable"`
	UserLimitOverride *int   `json:"userLimitOverride"`
}

// GetHttpsProxyInbounds returns every HTTPS Proxy inbound.
func (s *HttpsProxyService) GetHttpsProxyInbounds() ([]*model.Inbound, error) {
	db := database.GetDB()
	var inbounds []*model.Inbound
	err := db.Model(model.Inbound{}).Where("protocol = ?", model.HTTPSPROXY).Find(&inbounds).Error
	if err != nil {
		return nil, err
	}
	return inbounds, nil
}

func (s *HttpsProxyService) parseSettings(inbound *model.Inbound) (*httpsProxySettings, error) {
	settings := &httpsProxySettings{}
	if err := json.Unmarshal([]byte(inbound.Settings), settings); err != nil {
		return nil, err
	}
	return settings, nil
}

func (s *HttpsProxyService) activeClients(settings *httpsProxySettings) []httpsProxyClient {
	out := make([]httpsProxyClient, 0, len(settings.Clients))
	for _, c := range settings.Clients {
		if strings.TrimSpace(c.ID) == "" || strings.TrimSpace(c.Password) == "" || strings.TrimSpace(c.Email) == "" {
			continue
		}
		if !c.Enable {
			continue
		}
		out = append(out, c)
	}
	return out
}

func effectiveHttpsProxyK(u *int) int {
	if u == nil {
		return 10
	}
	if *u <= 0 {
		return 0
	}
	if *u > 64 {
		return 64
	}
	return *u
}

// GetSocksPort returns the loopback socks inbound port for this inbound, following
// the panel-wide 12300+N convention (shared ID space with SSH and MTProto).
func (s *HttpsProxyService) GetSocksPort(inbound *model.Inbound) int {
	return 12300 + inbound.Id
}

// GetSocksConfig builds the paired loopback socks inbound this HTTPS Proxy egresses through.
func (s *HttpsProxyService) GetSocksConfig(inbound *model.Inbound) *xray.InboundConfig {
	settings, err := s.parseSettings(inbound)
	if err != nil {
		return nil
	}
	type socksAccount struct {
		User string `json:"user"`
		Pass string `json:"pass"`
	}
	accounts := make([]socksAccount, 0, len(settings.Clients))
	seen := map[string]bool{}
	for _, c := range s.activeClients(settings) {
		if seen[c.Email] {
			continue
		}
		seen[c.Email] = true
		accounts = append(accounts, socksAccount{User: c.Email, Pass: c.Email})
	}
	if len(accounts) == 0 {
		return nil
	}

	socksSettings, err := json.Marshal(struct {
		Auth     string         `json:"auth"`
		Accounts []socksAccount `json:"accounts"`
		UDP      bool           `json:"udp"`
	}{Auth: "password", Accounts: accounts, UDP: false})
	if err != nil {
		logger.Warning("HTTPS Proxy: socks settings marshal failed:", err)
		return nil
	}
	sniffing := `{"enabled":true,"destOverride":["tls","http","quic"]}`
	return &xray.InboundConfig{
		Listen:   json_util.RawMessage(`"127.0.0.1"`),
		Port:     s.GetSocksPort(inbound),
		Protocol: "socks",
		Settings: json_util.RawMessage(socksSettings),
		Tag:      inbound.Tag,
		Sniffing: json_util.RawMessage(sniffing),
	}
}

func (s *HttpsProxyService) getDisabledEmails() map[string]bool {
	disabled := map[string]bool{}
	db := database.GetDB()
	if db == nil {
		return disabled
	}
	var traffics []*xray.ClientTraffic
	if err := db.Model(xray.ClientTraffic{}).Where("enable = ?", false).Find(&traffics).Error; err != nil {
		return disabled
	}
	for _, t := range traffics {
		disabled[t.Email] = true
	}
	return disabled
}

// InitHttpsProxy brings enabled HTTPS Proxy listeners up at panel start.
func (s *HttpsProxyService) InitHttpsProxy() {
	inbounds, err := s.GetHttpsProxyInbounds()
	if err != nil || len(inbounds) == 0 {
		return
	}
	if err := s.RestartServices(); err != nil {
		logger.Warning("HTTPS Proxy: failed to start services:", err)
	}
}

// RestartServices reconciles running listeners with enabled inbounds in the DB.
func (s *HttpsProxyService) RestartServices() error {
	inbounds, err := s.GetHttpsProxyInbounds()
	if err != nil {
		return err
	}
	httpsProxyMgr.reconcile(s, inbounds)
	return nil
}

// StopServices closes every HTTPS Proxy listener and drops its sessions.
func (s *HttpsProxyService) StopServices() error {
	httpsProxyMgr.stopAll()
	return nil
}

// SetupRouting is a no-op: userspace relay with no kernel tunnel.
func (s *HttpsProxyService) SetupRouting() error { return nil }

// KillDisabledSessions closes live sessions for disabled accounts and trims to User Limit.
func (s *HttpsProxyService) KillDisabledSessions() {
	httpsProxyMgr.enforce(s, s.getDisabledEmails())
}

// DisableClients triggers immediate enforcement when clients are disabled.
func (s *HttpsProxyService) DisableClients(emails []string) {
	if len(emails) == 0 {
		return
	}
	httpsProxyMgr.enforce(s, s.getDisabledEmails())
}

// CollectTraffic returns per-(inboundId, email) usage deltas since the last call.
func (s *HttpsProxyService) CollectTraffic() []*xray.ClientTraffic {
	return httpsProxyMgr.collect()
}

// Available reports whether HTTPS Proxy can run here (always true: in-binary Go).
func (s *HttpsProxyService) Available() bool { return true }

// AnyRunning reports whether any HTTPS Proxy listener is currently bound.
func (s *HttpsProxyService) AnyRunning() bool { return httpsProxyMgr.anyRunning() }

// lookupAccount checks Proxy-Authorization Basic credentials live against the DB.
func (s *HttpsProxyService) lookupAccount(inboundId int, username, password string) (httpsProxyClient, bool) {
	inbound, err := s.inboundService.GetInbound(inboundId)
	if err != nil || inbound == nil || !inbound.Enable {
		return httpsProxyClient{}, false
	}
	settings, err := s.parseSettings(inbound)
	if err != nil {
		return httpsProxyClient{}, false
	}
	disabled := s.getDisabledEmails()
	for _, c := range s.activeClients(settings) {
		if c.ID != username {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(c.Password), []byte(password)) == 1 && !disabled[c.Email] {
			return c, true
		}
		return httpsProxyClient{}, false
	}
	return httpsProxyClient{}, false
}

func (s *HttpsProxyService) accountLimit(inboundId int, email string) (int, string) {
	inbound, err := s.inboundService.GetInbound(inboundId)
	if err != nil || inbound == nil {
		return 10, "accept"
	}
	settings, err := s.parseSettings(inbound)
	if err != nil {
		return 10, "accept"
	}
	k := effectiveHttpsProxyK(settings.UserLimit)
	key := accountKey(email)
	for _, c := range settings.Clients {
		if accountKey(c.Email) == key {
			k = resolveUserLimitOverride(k, c.UserLimitOverride)
			break
		}
	}
	return k, normUserLimitStrategy(settings.UserLimitStrategy)
}

// HttpsProxyClientConfig is one rendered client artifact for an account/endpoint.
type HttpsProxyClientConfig struct {
	Remark string `json:"remark"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	User   string `json:"user"`
	Pass   string `json:"pass"`
	Link   string `json:"link"`
	Plain  string `json:"plain"`
}

func httpsProxyShareLink(user, password, host string, port int, label string) string {
	u := &url.URL{
		Scheme: "https",
		User:   url.UserPassword(user, password),
		Host:   fmt.Sprintf("%s:%d", host, port),
	}
	link := u.String()
	if strings.TrimSpace(label) != "" {
		link += "#" + url.QueryEscape(label)
	}
	return link
}

// RenderClientConfigs builds client configs for one account on an HTTPS Proxy inbound.
func (s *HttpsProxyService) RenderClientConfigs(inbound *model.Inbound, email, endpointHost string) ([]HttpsProxyClientConfig, error) {
	settings, err := s.parseSettings(inbound)
	if err != nil {
		return nil, err
	}
	var target *httpsProxyClient
	key := accountKey(email)
	for i := range settings.Clients {
		if accountKey(settings.Clients[i].Email) == key {
			target = &settings.Clients[i]
			break
		}
	}
	if target == nil {
		return nil, fmt.Errorf("account %q not found on inbound %d", email, inbound.Id)
	}

	type endpointTarget struct {
		host   string
		port   int
		remark string
	}
	var targets []endpointTarget
	for _, ep := range settings.ExternalProxy {
		dest := strings.TrimSpace(ep.Dest)
		if dest == "" {
			continue
		}
		port := ep.Port
		if port <= 0 {
			port = inbound.Port
		}
		targets = append(targets, endpointTarget{host: dest, port: port, remark: strings.TrimSpace(ep.Remark)})
	}
	if len(targets) == 0 {
		host := endpointHost
		if l := strings.TrimSpace(inbound.Listen); l != "" && l != "0.0.0.0" {
			host = l
		}
		targets = append(targets, endpointTarget{host: host, port: inbound.Port})
	}

	out := make([]HttpsProxyClientConfig, 0, len(targets))
	for _, ep := range targets {
		label := inbound.Remark
		if ep.remark != "" {
			label = ep.remark
		}
		plain := fmt.Sprintf("Protocol: HTTPS Proxy\nHost: %s\nPort: %s\nUsername: %s\nPassword: %s",
			ep.host, strconv.Itoa(ep.port), target.ID, target.Password)
		out = append(out, HttpsProxyClientConfig{
			Remark: ep.remark,
			Host:   ep.host,
			Port:   ep.port,
			User:   target.ID,
			Pass:   target.Password,
			Link:   httpsProxyShareLink(target.ID, target.Password, ep.host, ep.port, label),
			Plain:  plain,
		})
	}
	return out, nil
}
