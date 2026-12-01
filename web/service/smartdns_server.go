package service

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/xray"
	"github.com/miekg/dns"
)

const smartDnsLogCap = 250

var smartDnsMgr = newSmartDnsManager()

type smartDnsIPAuth struct {
	InboundId int
	Email     string
	ExpiresAt int64
}

type smartDnsSubAuth struct {
	InboundId int
	Email     string
	SubID     string
	AutoReg   bool
}

type smartDnsCacheItem struct {
	msg       *dns.Msg
	expiresAt time.Time
}

type smartDnsServerInstance struct {
	inboundId    int
	tag          string
	listen       string
	port         int
	dotEnable    bool
	dotPort      int
	dohEnable    bool
	dohPort      int
	dohTls       bool
	allowPublic  bool
	autoRegDoh   bool
	replyIP      net.IP
	upstreams    []string
	matcher      *smartDnsDomainMatcher
	dnsServers   []*dns.Server
	httpServers  []*http.Server
	bindWarnings []string
	closing      bool
	mu           sync.Mutex
}

func (s *smartDnsServerInstance) stop() {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return
	}
	s.closing = true
	dnsList := append([]*dns.Server(nil), s.dnsServers...)
	httpList := append([]*http.Server(nil), s.httpServers...)
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, srv := range dnsList {
		_ = srv.ShutdownContext(ctx)
	}
	for _, srv := range httpList {
		_ = srv.Shutdown(ctx)
	}
}

type smartDnsManager struct {
	mu           sync.RWMutex
	instances    map[int]*smartDnsServerInstance
	ipToAuth     map[string]smartDnsIPAuth    // clientIPv4 -> auth
	subToAuth    map[string][]smartDnsSubAuth // subId -> active memberships
	cacheMu      sync.Mutex
	dnsCache     map[string]smartDnsCacheItem
	touchMu      sync.Mutex
	pendingTouch map[string]int64 // ip -> lastSeenMs
	logMu        sync.Mutex
	logs         []string
	hostCacheMu  sync.Mutex
	hostIPCache  map[string]cachedHostIP
}

type cachedHostIP struct {
	ip        net.IP
	expiresAt time.Time
}

func newSmartDnsManager() *smartDnsManager {
	return &smartDnsManager{
		instances:    map[int]*smartDnsServerInstance{},
		ipToAuth:     map[string]smartDnsIPAuth{},
		subToAuth:    map[string][]smartDnsSubAuth{},
		dnsCache:     map[string]smartDnsCacheItem{},
		pendingTouch: map[string]int64{},
		hostIPCache:  map[string]cachedHostIP{},
	}
}

func (m *smartDnsManager) AddLog(line string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	entry := time.Now().Format("2006-01-02 15:04:05") + " [SmartDNS] " + line
	m.logMu.Lock()
	m.logs = append(m.logs, entry)
	if len(m.logs) > smartDnsLogCap {
		m.logs = m.logs[len(m.logs)-smartDnsLogCap:]
	}
	m.logMu.Unlock()
}

func (m *smartDnsManager) Logs() string {
	m.logMu.Lock()
	out := strings.Join(m.logs, "\n")
	m.logMu.Unlock()
	if panelLogs := filterLogs("SmartDNS:"); panelLogs != "" {
		if out != "" {
			return out + "\n\n" + panelLogs
		}
		return panelLogs
	}
	return out
}

func (m *smartDnsManager) StopAll() {
	m.mu.Lock()
	toStop := make([]*smartDnsServerInstance, 0, len(m.instances))
	for _, inst := range m.instances {
		toStop = append(toStop, inst)
	}
	m.instances = map[int]*smartDnsServerInstance{}
	m.mu.Unlock()
	for _, inst := range toStop {
		inst.stop()
	}
}

func (m *smartDnsManager) AnyRunning() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, inst := range m.instances {
		if len(inst.dnsServers) > 0 || len(inst.httpServers) > 0 {
			return true
		}
	}
	return false
}

func (m *smartDnsManager) StatusDetail() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var warnings []string
	for _, inst := range m.instances {
		warnings = append(warnings, inst.bindWarnings...)
	}
	return strings.Join(warnings, "; ")
}

// RefreshSnapshot loads active DnsClientIP rows and enabled SmartDNS subscriptions into memory.
func (m *smartDnsManager) RefreshSnapshot() {
	db := database.GetDB()
	if db == nil {
		return
	}
	svc := &SmartDnsService{}
	inbounds, err := svc.GetSmartDnsInbounds()
	if err != nil {
		return
	}
	nowMs := time.Now().UnixMilli()
	traffics := loadTrafficMap(db)

	enabledIn := map[int]bool{}
	subMap := map[string][]smartDnsSubAuth{}
	for _, in := range inbounds {
		if !isInboundOperational(in, nowMs) {
			continue
		}
		enabledIn[in.Id] = true
		st, err := svc.effectiveSmartDnsSettings(in)
		if err != nil {
			continue
		}
		for _, c := range st.Clients {
			sub := strings.TrimSpace(c.SubID)
			if sub == "" {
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
			subMap[sub] = append(subMap[sub], smartDnsSubAuth{
				InboundId: in.Id,
				Email:     c.Email,
				SubID:     sub,
				AutoReg:   st.autoRegDohOn(),
			})
		}
	}

	var rows []model.DnsClientIP
	_ = db.Where("expires_at = 0 OR expires_at > ?", nowMs).Find(&rows).Error
	ipMap := make(map[string]smartDnsIPAuth, len(rows))
	for _, r := range rows {
		if enabledIn[r.InboundId] {
			ipMap[r.IP] = smartDnsIPAuth{
				InboundId: r.InboundId,
				Email:     r.Email,
				ExpiresAt: r.ExpiresAt,
			}
		}
	}

	m.mu.Lock()
	m.ipToAuth = ipMap
	m.subToAuth = subMap
	m.mu.Unlock()
}

func (m *smartDnsManager) touchLastSeen(ip string) {
	nowMs := time.Now().UnixMilli()
	m.touchMu.Lock()
	prev := m.pendingTouch[ip]
	if nowMs-prev >= 60_000 {
		m.pendingTouch[ip] = nowMs
	}
	m.touchMu.Unlock()
}

// FlushPendingLastSeen batches throttled LastSeenAt updates to SQLite.
func (m *smartDnsManager) FlushPendingLastSeen() {
	m.touchMu.Lock()
	if len(m.pendingTouch) == 0 {
		m.touchMu.Unlock()
		return
	}
	batch := m.pendingTouch
	m.pendingTouch = map[string]int64{}
	m.touchMu.Unlock()

	db := database.GetDB()
	if db == nil {
		return
	}
	for ip, ts := range batch {
		_ = db.Model(&model.DnsClientIP{}).Where("ip = ? AND last_seen_at < ?", ip, ts).
			Update("last_seen_at", ts).Error
	}
}

func (m *smartDnsManager) Reconcile(svc *SmartDnsService, inbounds []*model.Inbound) {
	desired := map[int]*model.Inbound{}
	for _, in := range inbounds {
		if isInboundOperational(in, time.Now().UnixMilli()) {
			desired[in.Id] = in
		}
	}

	// Stop existing instances unconditionally before rebinding changed or removed inbounds
	// so ports and compiled domain matchers always match current DB + Core Settings state.
	m.StopAll()

	next := map[int]*smartDnsServerInstance{}
	for id, in := range desired {
		st, err := svc.effectiveSmartDnsSettings(in)
		if err != nil {
			logger.Warningf("SmartDNS: invalid settings on inbound #%d: %v", id, err)
			continue
		}
		inst := m.startInstance(in, st)
		next[id] = inst
	}

	m.mu.Lock()
	m.instances = next
	m.mu.Unlock()
}

func (m *smartDnsManager) startInstance(in *model.Inbound, st *smartDnsSettings) *smartDnsServerInstance {
	replyIP := m.resolveReplyIP(in, st)
	var autoLocals []string
	if d := normalizeDomainToken(st.DohDomain); d != "" {
		autoLocals = append(autoLocals, "full:"+d)
	}
	matcher := compileSmartDnsMatcher(st.Presets, st.Domains, st.BypassDomains, autoLocals)

	inst := &smartDnsServerInstance{
		inboundId:   in.Id,
		tag:         in.Tag,
		listen:      in.Listen,
		port:        in.Port,
		dotEnable:   st.dotOn(),
		dotPort:     st.DotPort,
		dohEnable:   st.dohOn(),
		dohPort:     st.DohPort,
		dohTls:      st.DohTls,
		allowPublic: st.AllowPublicDns,
		autoRegDoh:  st.autoRegDohOn(),
		replyIP:     replyIP,
		upstreams:   parseUpstreams(st.Upstream),
		matcher:     matcher,
	}

	listenIPs := resolveSmartDnsListenIPs(in.Listen)

	// 1. Plain DNS (UDP + TCP)
	if st.dnsOn() && in.Port > 0 && in.Port <= 65535 {
		for _, ip := range listenIPs {
			addr := net.JoinHostPort(ip, strconv.Itoa(in.Port))
			handler := m.dnsHandler(inst)
			if pc, err := net.ListenPacket("udp", addr); err != nil {
				msg := fmt.Sprintf("UDP %s bind failed: %v", addr, err)
				inst.bindWarnings = append(inst.bindWarnings, msg)
				m.AddLog(msg)
				logger.Warning("SmartDNS:", msg)
			} else {
				srv := &dns.Server{Addr: addr, Net: "udp", PacketConn: pc, Handler: handler, UDPSize: 4096}
				inst.dnsServers = append(inst.dnsServers, srv)
				go func(s *dns.Server) { _ = s.ActivateAndServe() }(srv)
				m.AddLog(fmt.Sprintf("listening DNS UDP on %s (inbound #%d)", addr, in.Id))
			}

			if ln, err := net.Listen("tcp", addr); err != nil {
				msg := fmt.Sprintf("TCP %s bind failed: %v", addr, err)
				inst.bindWarnings = append(inst.bindWarnings, msg)
				m.AddLog(msg)
				logger.Warning("SmartDNS:", msg)
			} else {
				srv := &dns.Server{Addr: addr, Net: "tcp", Listener: ln, Handler: handler}
				inst.dnsServers = append(inst.dnsServers, srv)
				go func(s *dns.Server) { _ = s.ActivateAndServe() }(srv)
				m.AddLog(fmt.Sprintf("listening DNS TCP on %s (inbound #%d)", addr, in.Id))
			}
		}
	}

	var tlsCfg *tls.Config
	if (st.dotOn() && st.DotPort > 0) || (st.dohOn() && st.DohPort > 0 && st.DohTls) {
		var err error
		tlsCfg, err = loadSmartDnsTLSConfig(st, replyIP)
		if err != nil {
			msg := fmt.Sprintf("TLS certificate setup failed: %v", err)
			inst.bindWarnings = append(inst.bindWarnings, msg)
			m.AddLog(msg)
			logger.Warning("SmartDNS:", msg)
		}
	}

	// 2. DoT (DNS-over-TLS)
	if st.dotOn() && st.DotPort > 0 && st.DotPort <= 65535 && tlsCfg != nil {
		for _, ip := range listenIPs {
			addr := net.JoinHostPort(ip, strconv.Itoa(st.DotPort))
			baseLn, err := net.Listen("tcp", addr)
			if err != nil {
				msg := fmt.Sprintf("DoT %s bind failed: %v", addr, err)
				inst.bindWarnings = append(inst.bindWarnings, msg)
				m.AddLog(msg)
				logger.Warning("SmartDNS:", msg)
				continue
			}
			tlsLn := tls.NewListener(baseLn, tlsCfg)
			srv := &dns.Server{Addr: addr, Net: "tcp-tls", Listener: tlsLn, Handler: m.dnsHandler(inst)}
			inst.dnsServers = append(inst.dnsServers, srv)
			go func(s *dns.Server) { _ = s.ActivateAndServe() }(srv)
			m.AddLog(fmt.Sprintf("listening DoT on %s (inbound #%d)", addr, in.Id))
		}
	}

	// 3. DoH (DNS-over-HTTPS)
	if st.dohOn() && st.DohPort > 0 && st.DohPort <= 65535 {
		dohAddrs := resolveDohListenAddrs(in.Listen, st.DohPort, st.DohTls)
		mux := m.dohMux(inst)
		for _, addr := range dohAddrs {
			ln, err := net.Listen("tcp", addr)
			if err != nil {
				msg := fmt.Sprintf("DoH %s bind failed: %v", addr, err)
				inst.bindWarnings = append(inst.bindWarnings, msg)
				m.AddLog(msg)
				logger.Warning("SmartDNS:", msg)
				continue
			}
			if st.DohTls && tlsCfg != nil {
				ln = tls.NewListener(ln, tlsCfg)
			}
			hsrv := &http.Server{
				Addr:              addr,
				Handler:           mux,
				ReadHeaderTimeout: 5 * time.Second,
			}
			inst.httpServers = append(inst.httpServers, hsrv)
			go func(s *http.Server, l net.Listener) { _ = s.Serve(l) }(hsrv, ln)
			m.AddLog(fmt.Sprintf("listening DoH (%s) on %s (inbound #%d)", map[bool]string{true: "TLS", false: "HTTP/NPM"}[st.DohTls], addr, in.Id))
		}
	}

	return inst
}

func (m *smartDnsManager) resolveReplyIP(in *model.Inbound, st *smartDnsSettings) net.IP {
	if ip := net.ParseIP(strings.TrimSpace(st.ReplyIP)).To4(); ip != nil {
		return ip
	}
	if len(st.ExternalProxy) > 0 {
		dest := strings.TrimSpace(st.ExternalProxy[0].Dest)
		if ip := net.ParseIP(dest).To4(); ip != nil {
			return ip
		}
		if dest != "" {
			if ip := m.lookupCachedHostIPv4(dest); ip != nil {
				return ip
			}
		}
	}
	if in != nil && !listenIsWildcard(in.Listen) {
		if ip := net.ParseIP(strings.TrimSpace(in.Listen)).To4(); ip != nil && !ip.IsLoopback() {
			return ip
		}
	}
	if primary := primaryNonLoopbackIPv4(); primary != "" {
		if ip := net.ParseIP(primary).To4(); ip != nil {
			return ip
		}
	}
	return net.IPv4(127, 0, 0, 1)
}

func (m *smartDnsManager) lookupCachedHostIPv4(host string) net.IP {
	now := time.Now()
	m.hostCacheMu.Lock()
	if ent, ok := m.hostIPCache[host]; ok && ent.expiresAt.After(now) {
		m.hostCacheMu.Unlock()
		return ent.ip
	}
	m.hostCacheMu.Unlock()

	ips, err := net.LookupIP(host)
	if err != nil {
		return nil
	}
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil && !ip4.IsLoopback() {
			m.hostCacheMu.Lock()
			m.hostIPCache[host] = cachedHostIP{ip: ip4, expiresAt: now.Add(5 * time.Minute)}
			m.hostCacheMu.Unlock()
			return ip4
		}
	}
	return nil
}

func (m *smartDnsManager) dnsHandler(inst *smartDnsServerInstance) dns.HandlerFunc {
	return func(w dns.ResponseWriter, req *dns.Msg) {
		clientIP := ""
		if w.RemoteAddr() != nil {
			if h, _, err := net.SplitHostPort(w.RemoteAddr().String()); err == nil {
				clientIP = h
			} else {
				clientIP = w.RemoteAddr().String()
			}
		}
		resp := m.processDnsQuery(inst, req, clientIP, "", "")
		_ = w.WriteMsg(resp)
	}
}

func (m *smartDnsManager) dohMux(inst *smartDnsServerInstance) http.Handler {
	mux := http.NewServeMux()
	handle := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
			return
		}
		subId := ""
		if after, ok := strings.CutPrefix(r.URL.Path, "/dns-query/"); ok {
			subId = strings.Trim(after, "/")
		} else if r.URL.Path != "/dns-query" {
			http.NotFound(w, r)
			return
		}

		var wire []byte
		switch r.Method {
		case http.MethodPost:
			body, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
			if err != nil || len(body) == 0 {
				http.Error(w, "bad dns payload", http.StatusBadRequest)
				return
			}
			wire = body
		case http.MethodGet:
			raw := r.URL.Query().Get("dns")
			if raw == "" {
				http.Error(w, "missing dns param", http.StatusBadRequest)
				return
			}
			decoded, err := base64.RawURLEncoding.DecodeString(raw)
			if err != nil {
				http.Error(w, "invalid dns base64url", http.StatusBadRequest)
				return
			}
			wire = decoded
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		req := new(dns.Msg)
		if err := req.Unpack(wire); err != nil {
			http.Error(w, "malformed dns packet", http.StatusBadRequest)
			return
		}

		clientIP := ExtractTrustedClientIP(r)
		resp := m.processDnsQuery(inst, req, clientIP, subId, r.UserAgent())
		packed, err := resp.Pack()
		if err != nil {
			http.Error(w, "failed to encode dns response", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Header().Set("Cache-Control", "max-age=60")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(packed)
	}
	mux.HandleFunc("/", handle)
	return mux
}

func (m *smartDnsManager) processDnsQuery(inst *smartDnsServerInstance, req *dns.Msg, clientIP, subId, userAgent string) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.RecursionAvailable = true

	if len(req.Question) == 0 {
		resp.Rcode = dns.RcodeFormatError
		return resp
	}

	cleanIP, _ := parseValidClientIPv4(clientIP)
	authorized := false
	nowMs := time.Now().UnixMilli()

	m.mu.RLock()
	if subId != "" {
		if subs, ok := m.subToAuth[subId]; ok {
			for _, sa := range subs {
				if sa.InboundId == inst.inboundId {
					authorized = true
					break
				}
			}
		}
	}
	ipAuth, ipOK := m.ipToAuth[cleanIP]
	m.mu.RUnlock()

	if !authorized && ipOK && ipAuth.InboundId == inst.inboundId && (ipAuth.ExpiresAt == 0 || ipAuth.ExpiresAt > nowMs) {
		authorized = true
		m.touchLastSeen(cleanIP)
	} else if authorized && cleanIP != "" && inst.autoRegDoh && (!ipOK || ipAuth.InboundId != inst.inboundId) {
		// Automatically capture or refresh dynamic IP from authenticated DoH requests
		// when arriving over direct DoT/DoH or NPM with real client IP headers.
		ipObj := net.ParseIP(cleanIP).To4()
		if ipObj != nil && !ipObj.IsLoopback() && !ipObj.IsPrivate() {
			go func(sub, inIP, ua string, inID int) {
				_, _ = (&SmartDnsService{}).RegisterClientIPBySubId(sub, inID, inIP, "doh", ua)
			}(subId, cleanIP, userAgent, inst.inboundId)
		}
	}

	if !authorized {
		if !inst.allowPublic {
			resp.Rcode = dns.RcodeRefused
			return resp
		}
		return m.forwardUpstream(inst, req)
	}

	q := req.Question[0]
	if inst.matcher != nil && inst.matcher.ShouldIntercept(q.Name) {
		switch q.Qtype {
		case dns.TypeA:
			replyIP := inst.replyIP
			if replyIP != nil {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{
						Name:   q.Name,
						Rrtype: dns.TypeA,
						Class:  dns.ClassINET,
						Ttl:    60,
					},
					A: replyIP,
				})
			}
			return resp
		case dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB:
			// Return NOERROR/NODATA so browsers do not bypass via IPv6 or ECH/HTTPS hints.
			return resp
		}
	}

	return m.forwardUpstream(inst, req)
}

func (m *smartDnsManager) forwardUpstream(inst *smartDnsServerInstance, req *dns.Msg) *dns.Msg {
	q := req.Question[0]
	cacheKey := strings.ToLower(q.Name) + "|" + strconv.Itoa(int(q.Qtype)) + "|" + strconv.Itoa(int(q.Qclass))

	m.cacheMu.Lock()
	if ent, ok := m.dnsCache[cacheKey]; ok && ent.expiresAt.After(time.Now()) {
		cached := ent.msg.Copy()
		m.cacheMu.Unlock()
		cached.Id = req.Id
		return cached
	}
	m.cacheMu.Unlock()

	udpClient := &dns.Client{Net: "udp", Timeout: 3 * time.Second}
	tcpClient := &dns.Client{Net: "tcp", Timeout: 3 * time.Second}

	var answer *dns.Msg
	for _, up := range inst.upstreams {
		r, _, err := udpClient.Exchange(req, up)
		if err == nil && r != nil && r.Truncated {
			r, _, err = tcpClient.Exchange(req, up)
		}
		if err == nil && r != nil {
			answer = r
			break
		}
	}
	if answer == nil {
		fail := new(dns.Msg)
		fail.SetReply(req)
		fail.Rcode = dns.RcodeServerFailure
		return fail
	}

	if answer.Rcode == dns.RcodeSuccess && len(answer.Answer) > 0 {
		minTTL := uint32(300)
		for _, rr := range answer.Answer {
			if rr.Header().Ttl < minTTL {
				minTTL = rr.Header().Ttl
			}
		}
		if minTTL < 15 {
			minTTL = 15
		}
		copyAns := answer.Copy()
		m.cacheMu.Lock()
		if len(m.dnsCache) >= 2048 {
			now := time.Now()
			for k, v := range m.dnsCache {
				if !v.expiresAt.After(now) {
					delete(m.dnsCache, k)
				}
			}
			if len(m.dnsCache) >= 2048 {
				m.dnsCache = map[string]smartDnsCacheItem{}
			}
		}
		m.dnsCache[cacheKey] = smartDnsCacheItem{
			msg:       copyAns,
			expiresAt: time.Now().Add(time.Duration(minTTL) * time.Second),
		}
		m.cacheMu.Unlock()
	}

	return answer
}

// --- Network interface & TLS certificate helpers --------------------------------

// primaryNonLoopbackIPv4 returns the host's primary WAN/NIC IPv4 address, preferring the
// default-route interface in /proc/net/route and ignoring loopback/Docker/VPN tunnel links.
func primaryNonLoopbackIPv4() string {
	defaultIface := defaultRouteIfaceName()
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var fallback string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isIgnoredHostInterface(iface.Name) {
			continue
		}
		ip := firstGlobalOrPrivateIPv4(iface)
		if ip == "" {
			continue
		}
		if defaultIface != "" && iface.Name == defaultIface {
			return ip
		}
		if fallback == "" {
			fallback = ip
		}
	}
	return fallback
}

func defaultRouteIfaceName() string {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && fields[1] == "00000000" {
			return fields[0]
		}
	}
	return ""
}

func isIgnoredHostInterface(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	for _, pfx := range []string{"lo", "docker", "br-", "veth", "virbr", "tun", "tap", "ppp", "l2tp", "pptp", "wg", "awg", "cgre", "vout-", "vpn-"} {
		if strings.HasPrefix(n, pfx) {
			return true
		}
	}
	return false
}

func allGlobalOrPrivateIPv4s(iface net.Interface) []string {
	addrs, err := iface.Addrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		ip4 := ip.To4()
		if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsUnspecified() {
			continue
		}
		out = append(out, ip4.String())
	}
	return out
}

func firstGlobalOrPrivateIPv4(iface net.Interface) string {
	ips := allGlobalOrPrivateIPv4s(iface)
	if len(ips) > 0 {
		return ips[0]
	}
	return ""
}

// resolveSmartDnsListenIPs avoids wildcard 0.0.0.0 so plain DNS :53 does not collide with
// systemd-resolved's loopback stub listeners on 127.0.0.53 / 127.0.0.54.
func resolveSmartDnsListenIPs(listen string) []string {
	if !listenIsWildcard(listen) {
		return []string{strings.TrimSpace(listen)}
	}
	primary := primaryNonLoopbackIPv4()
	seen := map[string]bool{}
	var out []string
	if primary != "" {
		seen[primary] = true
		out = append(out, primary)
	}
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || isIgnoredHostInterface(iface.Name) {
				continue
			}
			for _, ip := range allGlobalOrPrivateIPv4s(iface) {
				if !seen[ip] {
					seen[ip] = true
					out = append(out, ip)
				}
			}
		}
	}
	if len(out) == 0 {
		return []string{"127.0.0.1"}
	}
	return out
}

func dockerBridgeGatewayIPv4s() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		n := strings.ToLower(iface.Name)
		if n == "docker0" || strings.HasPrefix(n, "br-") {
			if ip := firstGlobalOrPrivateIPv4(iface); ip != "" {
				out = append(out, ip)
			}
		}
	}
	return out
}

func resolveDohListenAddrs(listen string, port int, dohTls bool) []string {
	p := strconv.Itoa(port)
	if !listenIsWildcard(listen) {
		return []string{net.JoinHostPort(strings.TrimSpace(listen), p)}
	}
	if dohTls {
		ips := resolveSmartDnsListenIPs("")
		out := make([]string, 0, len(ips))
		for _, ip := range ips {
			out = append(out, net.JoinHostPort(ip, p))
		}
		return out
	}
	// Behind NPM: bind localhost + Docker bridge gateways so host and containerized NPM can proxy
	// to DoH without opening plain HTTP DoH directly to the public internet.
	seen := map[string]bool{"127.0.0.1": true}
	addrs := []string{net.JoinHostPort("127.0.0.1", p)}
	for _, gw := range dockerBridgeGatewayIPv4s() {
		if !seen[gw] {
			seen[gw] = true
			addrs = append(addrs, net.JoinHostPort(gw, p))
		}
	}
	return addrs
}

// ExtractTrustedClientIP determines the caller's IPv4 safely, accepting proxy headers only
// when the direct socket peer is loopback or an RFC1918/Docker bridge address (e.g. NPM).
func ExtractTrustedClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	remoteHost := r.RemoteAddr
	if h, _, err := net.SplitHostPort(remoteHost); err == nil {
		remoteHost = h
	}
	remoteIP := net.ParseIP(strings.Trim(remoteHost, "[]"))
	trustedProxy := remoteIP != nil && (remoteIP.IsLoopback() || remoteIP.IsPrivate())

	if trustedProxy {
		for _, header := range []string{"CF-Connecting-IP", "X-Real-IP"} {
			if v, err := parseValidClientIPv4(r.Header.Get(header)); err == nil {
				return v
			}
		}
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			var fallback string
			for _, part := range strings.Split(xff, ",") {
				if v, err := parseValidClientIPv4(part); err == nil {
					ip := net.ParseIP(v)
					if ip != nil && !ip.IsLoopback() && !ip.IsPrivate() {
						return v
					}
					if fallback == "" {
						fallback = v
					}
				}
			}
			if fallback != "" {
				return fallback
			}
		}
	}
	if v, err := parseValidClientIPv4(remoteHost); err == nil {
		return v
	}
	return remoteHost
}

func loadSmartDnsTLSConfig(st *smartDnsSettings, replyIP net.IP) (*tls.Config, error) {
	if st.tlsUsesFile() {
		if strings.TrimSpace(st.CertificateFile) != "" && strings.TrimSpace(st.KeyFile) != "" {
			cert, err := tls.LoadX509KeyPair(strings.TrimSpace(st.CertificateFile), strings.TrimSpace(st.KeyFile))
			if err != nil {
				return nil, err
			}
			return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
		}
	} else if strings.TrimSpace(st.Certificate) != "" && strings.TrimSpace(st.Key) != "" {
		cert, err := tls.X509KeyPair([]byte(st.Certificate), []byte(st.Key))
		if err != nil {
			return nil, err
		}
		return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
	}

	var settingSvc SettingService
	certPath, _ := settingSvc.GetCertFile()
	keyPath, _ := settingSvc.GetKeyFile()
	if strings.TrimSpace(certPath) != "" && strings.TrimSpace(keyPath) != "" {
		if cert, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
			return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
		}
	}

	// Auto-generate and persist a reusable ECDSA self-signed pair inside the DB folder.
	certDir := filepath.Join(config.GetDBFolderPath(), "smartdns_cert")
	fallbackCert := filepath.Join(certDir, "panel.crt")
	fallbackKey := filepath.Join(certDir, "panel.key")
	if cert, err := tls.LoadX509KeyPair(fallbackCert, fallbackKey); err == nil {
		return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
	}
	ipStr := ""
	if replyIP != nil {
		ipStr = replyIP.String()
	}
	cPath, kPath, err := GeneratePanelSelfSignedCert(certDir, ipStr)
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(cPath, kPath)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
}

// Keep binary import used cleanly when needed for DNS packet helpers.
var _ = binary.BigEndian
