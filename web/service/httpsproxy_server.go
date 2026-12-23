package service

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

var httpsProxyMgr = newHttpsProxyManager()

type httpsProxyManager struct {
	mu       sync.Mutex
	servers  map[int]*httpsProxyServer
	sessions map[string]map[*httpsProxySession]struct{}
	counters map[httpsProxyAcctKey]*httpsProxyAcct
}

type httpsProxyAcctKey struct {
	inboundId int
	email     string
}

type httpsProxyAcct struct {
	up   atomic.Int64
	down atomic.Int64
}

type httpsProxyServer struct {
	inboundId     int
	listen        string
	port          int
	certSig       string
	decoyFallback bool
	socksPort     int
	ln            net.Listener
	svc           *HttpsProxyService
	closing       atomic.Bool
}

type httpsProxySession struct {
	inboundId int
	email     string
	srcIP     string
	since     time.Time
	conn      net.Conn
	acct      *httpsProxyAcct
}

func newHttpsProxyManager() *httpsProxyManager {
	return &httpsProxyManager{
		servers:  map[int]*httpsProxyServer{},
		sessions: map[string]map[*httpsProxySession]struct{}{},
		counters: map[httpsProxyAcctKey]*httpsProxyAcct{},
	}
}

func httpsProxyCertSig(st *httpsProxySettings) string {
	h := sha256.New()
	fmt.Fprintf(h, "%v|%s|%s|%s|%s|%v",
		st.tlsUsesFile(),
		strings.TrimSpace(st.CertificateFile),
		strings.TrimSpace(st.KeyFile),
		strings.TrimSpace(st.Certificate),
		strings.TrimSpace(st.Key),
		st.DecoyFallback,
	)
	return hex.EncodeToString(h.Sum(nil))
}

func loadHttpsProxyTLSConfig(st *httpsProxySettings, listenAddr string) (*tls.Config, error) {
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

	certDir := filepath.Join(config.GetDBFolderPath(), "httpsproxy_cert")
	fallbackCert := filepath.Join(certDir, "panel.crt")
	fallbackKey := filepath.Join(certDir, "panel.key")
	if cert, err := tls.LoadX509KeyPair(fallbackCert, fallbackKey); err == nil {
		return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
	}
	cPath, kPath, err := GeneratePanelSelfSignedCert(certDir, listenAddr)
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(cPath, kPath)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
}

func (m *httpsProxyManager) reconcile(svc *HttpsProxyService, inbounds []*model.Inbound) {
	desired := map[int]*model.Inbound{}
	for _, in := range inbounds {
		if in.Enable {
			desired[in.Id] = in
		}
	}

	m.mu.Lock()
	var toStop []*httpsProxyServer
	for id, srv := range m.servers {
		in, ok := desired[id]
		if !ok {
			toStop = append(toStop, srv)
			continue
		}
		st, err := svc.parseSettings(in)
		if err != nil {
			continue
		}
		listen := strings.TrimSpace(in.Listen)
		if in.Port != srv.port || listen != srv.listen || httpsProxyCertSig(st) != srv.certSig {
			toStop = append(toStop, srv)
		}
	}
	for _, srv := range toStop {
		delete(m.servers, srv.inboundId)
	}
	m.mu.Unlock()
	for _, srv := range toStop {
		srv.close()
	}

	for id, in := range desired {
		m.mu.Lock()
		_, running := m.servers[id]
		m.mu.Unlock()
		if running {
			continue
		}
		srv, err := m.startServer(svc, in)
		if err != nil {
			logger.Warning("HTTPS Proxy: failed to bind inbound", id, "port", in.Port, ":", err)
			continue
		}
		m.mu.Lock()
		m.servers[id] = srv
		m.mu.Unlock()
	}
}

func (m *httpsProxyManager) startServer(svc *HttpsProxyService, inbound *model.Inbound) (*httpsProxyServer, error) {
	settings, err := svc.parseSettings(inbound)
	if err != nil {
		return nil, err
	}
	listen := strings.TrimSpace(inbound.Listen)
	tlsCfg, err := loadHttpsProxyTLSConfig(settings, listen)
	if err != nil {
		return nil, fmt.Errorf("tls config: %w", err)
	}
	addr := net.JoinHostPort(listen, strconv.Itoa(inbound.Port))
	if listen == "" {
		addr = fmt.Sprintf(":%d", inbound.Port)
	}
	ln, err := tls.Listen("tcp", addr, tlsCfg)
	if err != nil {
		return nil, err
	}
	srv := &httpsProxyServer{
		inboundId:     inbound.Id,
		listen:        listen,
		port:          inbound.Port,
		certSig:       httpsProxyCertSig(settings),
		decoyFallback: settings.DecoyFallback,
		socksPort:     svc.GetSocksPort(inbound),
		ln:            ln,
		svc:           svc,
	}
	go m.acceptLoop(srv)
	logger.Infof("HTTPS Proxy: listening on %s (inbound %d)", addr, inbound.Id)
	return srv, nil
}

func (m *httpsProxyManager) acceptLoop(srv *httpsProxyServer) {
	for {
		conn, err := srv.ln.Accept()
		if err != nil {
			if srv.closing.Load() {
				return
			}
			continue
		}
		go m.handleConn(srv, conn)
	}
}

func (s *httpsProxyServer) close() {
	s.closing.Store(true)
	if s.ln != nil {
		_ = s.ln.Close()
	}
}

func (m *httpsProxyManager) stopAll() {
	m.mu.Lock()
	var all []*httpsProxyServer
	for _, srv := range m.servers {
		all = append(all, srv)
	}
	m.servers = map[int]*httpsProxyServer{}
	var conns []net.Conn
	for _, set := range m.sessions {
		for sess := range set {
			conns = append(conns, sess.conn)
		}
	}
	m.sessions = map[string]map[*httpsProxySession]struct{}{}
	m.mu.Unlock()
	for _, srv := range all {
		srv.close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

func (m *httpsProxyManager) anyRunning() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.servers) > 0
}

func parseProxyBasicAuth(header string) (user, pass string, ok bool) {
	const prefix = "Basic "
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(header[len(prefix):]))
	if err != nil {
		return "", "", false
	}
	s := string(decoded)
	idx := strings.IndexByte(s, ':')
	if idx <= 0 {
		return "", "", false
	}
	return s[:idx], s[idx+1:], true
}

func writeProxyAuthRequired(conn net.Conn, decoy bool) {
	if decoy {
		body := "<!doctype html><html><head><title>Welcome</title></head><body><h1>It works.</h1></body></html>"
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		return
	}
	body := "Proxy Authentication Required"
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"HTTPS Proxy\"\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
}

func httpsProxyRemoteIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	if h, _, err := net.SplitHostPort(addr.String()); err == nil {
		return h
	}
	return addr.String()
}

func splitHostPortDefault(hostport, defaultPort string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
		portStr = defaultPort
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port: %s", portStr)
	}
	return host, port, nil
}

func (m *httpsProxyManager) handleConn(srv *httpsProxyServer, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	user, pass, ok := parseProxyBasicAuth(req.Header.Get("Proxy-Authorization"))
	if !ok {
		writeProxyAuthRequired(conn, srv.decoyFallback)
		return
	}
	acctClient, authed := srv.svc.lookupAccount(srv.inboundId, user, pass)
	if !authed {
		writeProxyAuthRequired(conn, false)
		return
	}

	srcIP := httpsProxyRemoteIP(conn.RemoteAddr())
	acct := m.acctFor(srv.inboundId, acctClient.Email)
	sess := &httpsProxySession{
		inboundId: srv.inboundId,
		email:     acctClient.Email,
		srcIP:     srcIP,
		since:     time.Now(),
		conn:      conn,
		acct:      acct,
	}
	k, strategy := srv.svc.accountLimit(srv.inboundId, acctClient.Email)
	evicted, allowed := m.admit(sess, k, strategy)
	for _, ev := range evicted {
		_ = ev.conn.Close()
	}
	if !allowed {
		_, _ = io.WriteString(conn, "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 19\r\nConnection: close\r\n\r\nIP limit exceeded.\n")
		return
	}
	defer m.removeSession(sess)

	if req.Method == http.MethodConnect {
		destHost, destPort, err := splitHostPortDefault(req.RequestURI, "443")
		if err != nil {
			_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
			return
		}
		upstream, err := dialSocksConnect(srv.socksPort, acctClient.Email, destHost, destPort)
		if err != nil {
			_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
			return
		}
		defer upstream.Close()
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		m.relayBidirectional(conn, br, upstream, acct)
		return
	}

	// Plain HTTP proxy request (GET http://example.com/... HTTP/1.1)
	if req.URL.Host == "" {
		writeProxyAuthRequired(conn, srv.decoyFallback)
		return
	}
	destHost, destPort, err := splitHostPortDefault(req.URL.Host, "80")
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return
	}
	upstream, err := dialSocksConnect(srv.socksPort, acctClient.Email, destHost, destPort)
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	defer upstream.Close()

	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	req.RequestURI = ""
	if err := req.Write(upstream); err != nil {
		return
	}
	m.relayBidirectional(conn, br, upstream, acct)
}

func (m *httpsProxyManager) relayBidirectional(client net.Conn, clientReader *bufio.Reader, upstream net.Conn, acct *httpsProxyAcct) {
	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		n, _ := io.Copy(upstream, clientReader)
		if n > 0 {
			acct.up.Add(n)
		}
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		n, _ := io.Copy(client, upstream)
		if n > 0 {
			acct.down.Add(n)
		}
		if cw, ok := client.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	<-done
	_ = client.Close()
	_ = upstream.Close()
	<-done
}

func (m *httpsProxyManager) admit(sess *httpsProxySession, k int, strategy string) (evicted []*httpsProxySession, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	set := m.sessions[sess.email]
	if set == nil {
		set = map[*httpsProxySession]struct{}{}
		m.sessions[sess.email] = set
	}
	ipFirst := map[string]time.Time{}
	for s := range set {
		if t, seen := ipFirst[s.srcIP]; !seen || s.since.Before(t) {
			ipFirst[s.srcIP] = s.since
		}
	}
	_, sameDevice := ipFirst[sess.srcIP]
	if k <= 0 || sameDevice || len(ipFirst) < k {
		set[sess] = struct{}{}
		return nil, true
	}
	if strategy != "accept" {
		return nil, false
	}
	oldestIP := ""
	var oldestT time.Time
	for ip, t := range ipFirst {
		if oldestIP == "" || t.Before(oldestT) {
			oldestIP, oldestT = ip, t
		}
	}
	for s := range set {
		if s.srcIP == oldestIP {
			evicted = append(evicted, s)
			delete(set, s)
		}
	}
	set[sess] = struct{}{}
	return evicted, true
}

func (m *httpsProxyManager) removeSession(sess *httpsProxySession) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if set := m.sessions[sess.email]; set != nil {
		delete(set, sess)
		if len(set) == 0 {
			delete(m.sessions, sess.email)
		}
	}
}

func (m *httpsProxyManager) acctFor(inboundId int, email string) *httpsProxyAcct {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := httpsProxyAcctKey{inboundId: inboundId, email: email}
	a := m.counters[key]
	if a == nil {
		a = &httpsProxyAcct{}
		m.counters[key] = a
	}
	return a
}

func (m *httpsProxyManager) collect() []*xray.ClientTraffic {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*xray.ClientTraffic
	for key, a := range m.counters {
		up := a.up.Swap(0)
		down := a.down.Swap(0)
		if up == 0 && down == 0 {
			if _, live := m.sessions[key.email]; !live {
				delete(m.counters, key)
			}
			continue
		}
		out = append(out, &xray.ClientTraffic{Email: key.email, InboundId: key.inboundId, Up: up, Down: down})
	}
	return out
}

func (m *httpsProxyManager) enforce(svc *HttpsProxyService, disabled map[string]bool) {
	var toClose []*httpsProxySession
	m.mu.Lock()
	for email, set := range m.sessions {
		if len(set) == 0 {
			continue
		}
		if disabled[email] {
			for s := range set {
				toClose = append(toClose, s)
			}
			continue
		}
		inboundId := 0
		ipFirst := map[string]time.Time{}
		for s := range set {
			inboundId = s.inboundId
			if t, seen := ipFirst[s.srcIP]; !seen || s.since.Before(t) {
				ipFirst[s.srcIP] = s.since
			}
		}
		k, _ := svc.accountLimit(inboundId, email)
		if k <= 0 || len(ipFirst) <= k {
			continue
		}
		type ipt struct {
			ip string
			t  time.Time
		}
		arr := make([]ipt, 0, len(ipFirst))
		for ip, t := range ipFirst {
			arr = append(arr, ipt{ip, t})
		}
		sort.Slice(arr, func(i, j int) bool { return arr[i].t.Before(arr[j].t) })
		evictIP := map[string]bool{}
		for _, e := range arr[:len(arr)-k] {
			evictIP[e.ip] = true
		}
		for s := range set {
			if evictIP[s.srcIP] {
				toClose = append(toClose, s)
			}
		}
	}
	m.mu.Unlock()
	for _, s := range toClose {
		_ = s.conn.Close()
	}
}
