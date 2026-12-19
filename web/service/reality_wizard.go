package service

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	stdnet "net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"github.com/google/uuid"
)

var cloudflareNets []*stdnet.IPNet

func init() {
	cidrs := []string{
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
		"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
		"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
		"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
		"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
		"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
	}
	for _, c := range cidrs {
		if _, n, err := stdnet.ParseCIDR(c); err == nil {
			cloudflareNets = append(cloudflareNets, n)
		}
	}
}

func isCloudflareIP(ip stdnet.IP) bool {
	if ip == nil {
		return false
	}
	for _, n := range cloudflareNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func isCloudflareRemoteAddr(addr string) bool {
	host, _, err := stdnet.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip := stdnet.ParseIP(strings.Trim(host, "[]"))
	return isCloudflareIP(ip)
}

var realityPresetGroups = map[string][]string{
	"bigtech": {
		"www.apple.com", "www.icloud.com", "updates.cdn-apple.com", "swcdn.apple.com",
		"fonts.googleapis.com", "ajax.googleapis.com", "fonts.gstatic.com", "dl.google.com",
		"www.microsoft.com", "learn.microsoft.com", "azure.microsoft.com", "download.visualstudio.microsoft.com",
		"aws.amazon.com", "www.amazon.com",
	},
	"hardware": {
		"www.nvidia.com", "www.amd.com", "www.intel.com", "www.samsung.com",
		"www.cisco.com", "www.dell.com", "www.sony.com", "www.asus.com",
		"www.lenovo.com", "www.oracle.com", "www.adobe.com", "www.tesla.com",
	},
	"cloud_dev": {
		"registry.npmjs.org", "pypi.org", "hub.docker.com", "mirrors.edge.kernel.org",
		"ftp.debian.org", "archive.ubuntu.com", "cdn.jsdelivr.net",
		"www.jetbrains.com", "download.jetbrains.com", "repo.maven.apache.org",
	},
}

// GetRealityPresetDomains returns built-in non-Cloudflare candidate domains by pack name.
func GetRealityPresetDomains(group string) []string {
	g := strings.ToLower(strings.TrimSpace(group))
	if g == "" || g == "all" {
		order := []string{"bigtech", "hardware", "cloud_dev"}
		var out []string
		for _, k := range order {
			out = append(out, realityPresetGroups[k]...)
		}
		return dedupeDomains(out)
	}
	return dedupeDomains(realityPresetGroups[g])
}

func cleanCandidateDomain(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	if host, _, err := stdnet.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimSuffix(s, ".")
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 253 || !strings.Contains(s, ".") {
		return ""
	}
	if stdnet.ParseIP(strings.Trim(s, "[]")) != nil {
		return ""
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '.') {
			return ""
		}
	}
	if strings.HasPrefix(s, ".") || strings.HasPrefix(s, "-") || strings.Contains(s, "..") {
		return ""
	}
	return s
}

func isInternalDiscoveryDomain(d string) bool {
	return strings.HasSuffix(d, ".local") ||
		strings.HasSuffix(d, ".internal") ||
		strings.HasSuffix(d, ".arpa") ||
		strings.HasSuffix(d, ".lan") ||
		strings.HasSuffix(d, ".home") ||
		strings.HasSuffix(d, ".invalid") ||
		strings.HasSuffix(d, ".localhost")
}

func dedupeDomains(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		d := cleanCandidateDomain(raw)
		if d == "" {
			continue
		}
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	return out
}

// ParseRealityCandidateText extracts unique domains from pasted lines or CSV (e.g. Tranco rank,domain).
func ParseRealityCandidateText(raw string, limit int) []string {
	if limit <= 0 {
		limit = 500
	}
	lines := strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ';' || r == '\t' || r == ' '
	})
	var candidates []string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Handle CSV rows such as "1234,example.com" or comma-separated domains.
		parts := strings.Split(line, ",")
		for _, p := range parts {
			p = strings.Trim(strings.TrimSpace(p), `"'`)
			if d := cleanCandidateDomain(p); d != "" {
				candidates = append(candidates, d)
			}
		}
	}
	unique := dedupeDomains(candidates)
	if len(unique) > limit {
		unique = unique[:limit]
	}
	return unique
}

// RealityDiscoverResult reports domains discovered by one of the wizard sources.
type RealityDiscoverResult struct {
	Mode       string   `json:"mode"`
	BaseCIDR   string   `json:"baseCidr,omitempty"`
	ScannedIPs int      `json:"scannedIps,omitempty"`
	Open443    int      `json:"open443,omitempty"`
	Domains    []string `json:"domains"`
}

func resolveNeighborCIDR(raw string) (*stdnet.IPNet, error) {
	target := strings.TrimSpace(raw)
	if target == "" {
		serverIP := strings.TrimSpace(GetServerIPv4())
		if serverIP == "" || serverIP == "N/A" {
			return nil, fmt.Errorf("could not auto-detect server IPv4; please enter an IP or /24 CIDR")
		}
		target = serverIP
	}
	if !strings.Contains(target, "/") {
		ip := stdnet.ParseIP(target).To4()
		if ip == nil {
			return nil, fmt.Errorf("invalid IPv4 address: %s", target)
		}
		target = fmt.Sprintf("%d.%d.%d.0/24", ip[0], ip[1], ip[2])
	}
	ip, ipNet, err := stdnet.ParseCIDR(target)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR: %w", err)
	}
	if ip.To4() == nil {
		return nil, fmt.Errorf("only IPv4 subnets are supported for neighbor discovery")
	}
	ones, bits := ipNet.Mask.Size()
	if bits-ones > 8 {
		return nil, fmt.Errorf("subnet /%d is too large (maximum /24, 256 addresses)", ones)
	}
	return ipNet, nil
}

func enumerateCIDRHosts(ipNet *stdnet.IPNet) []stdnet.IP {
	ones, bits := ipNet.Mask.Size()
	total := 1 << (bits - ones)
	base := ipNet.IP.To4()
	if base == nil {
		return nil
	}
	startVal := binary.BigEndian.Uint32(base)
	ips := make([]stdnet.IP, 0, total)
	for i := 0; i < total; i++ {
		if total > 2 && (i == 0 || i == total-1) {
			continue // skip network & broadcast on /24../30
		}
		buf := make(stdnet.IP, 4)
		binary.BigEndian.PutUint32(buf, startVal+uint32(i))
		if isCloudflareIP(buf) || !buf.IsGlobalUnicast() || buf.IsPrivate() {
			continue
		}
		ips = append(ips, buf)
	}
	return ips
}

// DiscoverRealityCandidates discovers candidate domains from neighbor IPs, crt.sh, or preset packs.
func (s *ServerService) DiscoverRealityCandidates(mode, input string) (*RealityDiscoverResult, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	switch m {
	case "presets", "":
		return &RealityDiscoverResult{
			Mode:    "presets",
			Domains: GetRealityPresetDomains(input),
		}, nil

	case "crtsh":
		seed := cleanCandidateDomain(input)
		if seed == "" {
			return nil, fmt.Errorf("please enter a valid root domain (e.g. nvidia.com)")
		}
		domains, err := queryCrtShDomains(seed, 300)
		if err != nil {
			return nil, err
		}
		return &RealityDiscoverResult{
			Mode:    "crtsh",
			Domains: domains,
		}, nil

	case "neighbor":
		ipNet, err := resolveNeighborCIDR(input)
		if err != nil {
			return nil, err
		}
		ips := enumerateCIDRHosts(ipNet)
		if len(ips) == 0 {
			return &RealityDiscoverResult{
				Mode:     "neighbor",
				BaseCIDR: ipNet.String(),
				Domains:  []string{},
			}, nil
		}
		return discoverNeighborDomains(ipNet.String(), ips), nil

	default:
		return nil, fmt.Errorf("unknown discovery mode: %s", mode)
	}
}

func discoverNeighborDomains(cidrLabel string, ips []stdnet.IP) *RealityDiscoverResult {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	jobs := make(chan stdnet.IP, len(ips))
	for _, ip := range ips {
		jobs <- ip
	}
	close(jobs)

	var (
		mu      sync.Mutex
		open443 atomic.Int32
		found   []string
		wg      sync.WaitGroup
	)
	workers := 32
	if len(ips) < workers {
		workers = len(ips)
	}

	dialer := &stdnet.Dialer{Timeout: 1200 * time.Millisecond}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					return
				}
				ipStr := ip.String()
				dctx, dcancel := context.WithTimeout(ctx, 1300*time.Millisecond)
				rawConn, err := dialer.DialContext(dctx, "tcp", stdnet.JoinHostPort(ipStr, "443"))
				dcancel()
				if err != nil {
					continue
				}
				open443.Add(1)

				var localDomains []string
				tlsConn := tls.Client(rawConn, &tls.Config{
					InsecureSkipVerify: true, // discovery-only: harvesting SAN names from neighbor port 443
					NextProtos:         []string{"h2", "http/1.1"},
					MinVersion:         tls.VersionTLS13,
					MaxVersion:         tls.VersionTLS13,
				})
				hctx, hcancel := context.WithTimeout(ctx, 1300*time.Millisecond)
				if herr := tlsConn.HandshakeContext(hctx); herr == nil {
					cs := tlsConn.ConnectionState()
					if len(cs.PeerCertificates) > 0 {
						cert := cs.PeerCertificates[0]
						for _, name := range cert.DNSNames {
							if d := cleanCandidateDomain(name); d != "" && !isInternalDiscoveryDomain(d) {
								localDomains = append(localDomains, d)
							}
						}
						if d := cleanCandidateDomain(cert.Subject.CommonName); d != "" && !isInternalDiscoveryDomain(d) {
							localDomains = append(localDomains, d)
						}
					}
				}
				hcancel()
				_ = rawConn.Close()

				// Also try PTR lookup quickly if cert exposed nothing useful.
				if len(localDomains) == 0 {
					rctx, rcancel := context.WithTimeout(ctx, 500*time.Millisecond)
					if ptrs, perr := stdnet.DefaultResolver.LookupAddr(rctx, ipStr); perr == nil {
						for _, p := range ptrs {
							if d := cleanCandidateDomain(p); d != "" && !isInternalDiscoveryDomain(d) {
								localDomains = append(localDomains, d)
							}
						}
					}
					rcancel()
				}

				if len(localDomains) > 0 {
					mu.Lock()
					found = append(found, localDomains...)
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()

	unique := dedupeDomains(found)
	if len(unique) > 400 {
		unique = unique[:400]
	}
	sort.Strings(unique)
	return &RealityDiscoverResult{
		Mode:       "neighbor",
		BaseCIDR:   cidrLabel,
		ScannedIPs: len(ips),
		Open443:    int(open443.Load()),
		Domains:    unique,
	}
}

func queryCrtShDomains(seed string, limit int) ([]string, error) {
	reqURL := "https://crt.sh/?q=" + url.QueryEscape("%."+seed) + "&output=json"
	client := &http.Client{Timeout: 12 * time.Second}
	req, err := http.NewRequest(http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "vpn-ui-reality-wizard/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("crt.sh request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("crt.sh returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("failed reading crt.sh response: %w", err)
	}
	var rows []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, fmt.Errorf("invalid crt.sh JSON: %w", err)
	}
	var out []string
	for _, r := range rows {
		for _, line := range strings.Split(r.NameValue, "\n") {
			d := cleanCandidateDomain(line)
			if d != "" && !isInternalDiscoveryDomain(d) {
				out = append(out, d)
			}
		}
	}
	unique := dedupeDomains(out)
	sort.Strings(unique)
	if len(unique) > limit {
		unique = unique[:limit]
	}
	return unique, nil
}

// RealityScanItem describes one candidate domain's TLS 1.3 + h2 + Cloudflare check.
type RealityScanItem struct {
	Domain      string `json:"domain"`
	RemoteIP    string `json:"remoteIp,omitempty"`
	Cloudflare  bool   `json:"cloudflare"`
	TLS13       bool   `json:"tls13"`
	TLSVersion  string `json:"tlsVersion,omitempty"`
	ALPN        string `json:"alpn,omitempty"`
	H2          bool   `json:"h2"`
	CipherSuite string `json:"cipherSuite,omitempty"`
	CertExpiry  string `json:"certExpiry,omitempty"`
	LatencyMs   int64  `json:"latencyMs"`
	Compatible  bool   `json:"compatible"`
	Error       string `json:"error,omitempty"`
}

// RealityScanStatus holds live batch scan progress and sorted results.
type RealityScanStatus struct {
	Running           bool              `json:"running"`
	ExcludeCloudflare bool              `json:"excludeCloudflare"`
	Total             int               `json:"total"`
	Done              int               `json:"done"`
	CompatibleCount   int               `json:"compatibleCount"`
	CloudflareCount   int               `json:"cloudflareCount"`
	StartedAt         int64             `json:"startedAt,omitempty"`
	FinishedAt        int64             `json:"finishedAt,omitempty"`
	Results           []RealityScanItem `json:"results"`
}

var realityScanRunner struct {
	mu      sync.Mutex
	cancel  context.CancelFunc
	status  RealityScanStatus
	results []RealityScanItem
}

func sortRealityScanItems(items []RealityScanItem) {
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if a.Compatible != b.Compatible {
			return a.Compatible
		}
		if a.TLS13 != b.TLS13 {
			return a.TLS13
		}
		if (a.Error == "") != (b.Error == "") {
			return a.Error == ""
		}
		if a.LatencyMs != b.LatencyMs {
			return a.LatencyMs < b.LatencyMs
		}
		return a.Domain < b.Domain
	})
}

// GetRealityScanStatus returns the current batch scan progress and sorted results.
func (s *ServerService) GetRealityScanStatus() RealityScanStatus {
	realityScanRunner.mu.Lock()
	defer realityScanRunner.mu.Unlock()
	st := realityScanRunner.status
	cp := make([]RealityScanItem, len(realityScanRunner.results))
	copy(cp, realityScanRunner.results)
	sortRealityScanItems(cp)
	st.Results = cp
	return st
}

// StopRealityScan cancels any active bulk domain probe.
func (s *ServerService) StopRealityScan() RealityScanStatus {
	realityScanRunner.mu.Lock()
	if realityScanRunner.status.Running && realityScanRunner.cancel != nil {
		realityScanRunner.cancel()
	}
	realityScanRunner.mu.Unlock()
	return s.GetRealityScanStatus()
}

// StartRealityScan probes up to 500 candidate domains concurrently from the panel host.
func (s *ServerService) StartRealityScan(domains []string, excludeCloudflare bool) (RealityScanStatus, error) {
	cleaned := dedupeDomains(domains)
	if len(cleaned) == 0 {
		return RealityScanStatus{}, fmt.Errorf("no valid candidate domains provided")
	}
	if len(cleaned) > 500 {
		cleaned = cleaned[:500]
	}

	realityScanRunner.mu.Lock()
	if realityScanRunner.status.Running && realityScanRunner.cancel != nil {
		realityScanRunner.cancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	realityScanRunner.cancel = cancel
	realityScanRunner.results = make([]RealityScanItem, 0, len(cleaned))
	realityScanRunner.status = RealityScanStatus{
		Running:           true,
		ExcludeCloudflare: excludeCloudflare,
		Total:             len(cleaned),
		StartedAt:         time.Now().UnixMilli(),
	}
	realityScanRunner.mu.Unlock()

	go runRealityBatchScan(ctx, cleaned, excludeCloudflare)
	return s.GetRealityScanStatus(), nil
}

func runRealityBatchScan(ctx context.Context, domains []string, excludeCloudflare bool) {
	defer func() {
		realityScanRunner.mu.Lock()
		realityScanRunner.status.Running = false
		realityScanRunner.status.FinishedAt = time.Now().UnixMilli()
		realityScanRunner.cancel = nil
		realityScanRunner.mu.Unlock()
	}()

	jobs := make(chan string, len(domains))
	for _, d := range domains {
		jobs <- d
	}
	close(jobs)

	workers := 12
	if len(domains) < workers {
		workers = len(domains)
	}
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for domain := range jobs {
				if ctx.Err() != nil {
					return
				}
				probe, err := probeRealityTargetCtx(ctx, domain+":443", domain, nil, 5*time.Second)
				item := RealityScanItem{Domain: domain}
				if err != nil {
					item.Error = err.Error()
				} else {
					item.RemoteIP = probe.RemoteAddr
					if host, _, splitErr := stdnet.SplitHostPort(probe.RemoteAddr); splitErr == nil {
						item.RemoteIP = host
					}
					item.Cloudflare = isCloudflareRemoteAddr(probe.RemoteAddr)
					item.TLS13 = probe.TLS13
					item.TLSVersion = probe.TLSVersion
					item.ALPN = probe.ALPN
					item.H2 = probe.H2
					item.CipherSuite = probe.CipherSuite
					item.CertExpiry = probe.CertExpiry
					item.LatencyMs = probe.LatencyMs
					item.Error = probe.Error
					item.Compatible = probe.Compatible && (!excludeCloudflare || !item.Cloudflare)
				}

				realityScanRunner.mu.Lock()
				if ctx.Err() == nil {
					realityScanRunner.results = append(realityScanRunner.results, item)
					realityScanRunner.status.Done++
					if item.Compatible {
						realityScanRunner.status.CompatibleCount++
					}
					if item.Cloudflare {
						realityScanRunner.status.CloudflareCount++
					}
				}
				realityScanRunner.mu.Unlock()
			}
		}()
	}
	wg.Wait()
}

// extractTLSClientHelloSNI parses a TLS record carrying a ClientHello and returns the SNI hostname if present.
func extractTLSClientHelloSNI(buf []byte) string {
	// TLS record header: type(1)=0x16, version(2), length(2)
	if len(buf) < 5 || buf[0] != 0x16 {
		return ""
	}
	recLen := int(binary.BigEndian.Uint16(buf[3:5]))
	end := 5 + recLen
	if end > len(buf) {
		end = len(buf)
	}
	msg := buf[5:end]
	// Handshake header: msg_type(1)=0x01 (ClientHello), length(3)
	if len(msg) < 4 || msg[0] != 0x01 {
		return ""
	}
	pos := 4
	// legacy_version(2) + random(32)
	if len(msg) < pos+34 {
		return ""
	}
	pos += 34
	// session_id
	if len(msg) < pos+1 {
		return ""
	}
	sidLen := int(msg[pos])
	pos += 1 + sidLen
	// cipher_suites
	if len(msg) < pos+2 {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(msg[pos : pos+2]))
	pos += 2 + csLen
	// compression_methods
	if len(msg) < pos+1 {
		return ""
	}
	compLen := int(msg[pos])
	pos += 1 + compLen
	// extensions length
	if len(msg) < pos+2 {
		return ""
	}
	extLen := int(binary.BigEndian.Uint16(msg[pos : pos+2]))
	pos += 2
	extEnd := pos + extLen
	if extEnd > len(msg) {
		extEnd = len(msg)
	}
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(msg[pos : pos+2])
		eLen := int(binary.BigEndian.Uint16(msg[pos+2 : pos+4]))
		pos += 4
		if pos+eLen > extEnd {
			break
		}
		if extType == 0x0000 { // server_name extension
			if eLen < 2 {
				break
			}
			listLen := int(binary.BigEndian.Uint16(msg[pos : pos+2]))
			p := pos + 2
			listEnd := p + listLen
			if listEnd > pos+eLen {
				listEnd = pos + eLen
			}
			for p+3 <= listEnd {
				nameType := msg[p]
				nameLen := int(binary.BigEndian.Uint16(msg[p+1 : p+3]))
				p += 3
				if p+nameLen > listEnd {
					break
				}
				if nameType == 0x00 {
					return strings.ToLower(strings.TrimSpace(string(msg[p : p+nameLen])))
				}
				p += nameLen
			}
		}
		pos += eLen
	}
	return ""
}

func peekClientHelloSNI(conn stdnet.Conn) (sni string, peeked []byte, err error) {
	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	hdr := make([]byte, 5)
	if _, err = io.ReadFull(conn, hdr); err != nil {
		return "", nil, err
	}
	if hdr[0] != 0x16 {
		return "", hdr, nil
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen <= 0 || recLen > 16384 {
		return "", hdr, nil
	}
	buf := make([]byte, 5+recLen)
	copy(buf[:5], hdr)
	n, rerr := io.ReadAtLeast(conn, buf[5:], recLen)
	buf = buf[:5+n]
	if rerr != nil && n == 0 {
		return "", buf, rerr
	}
	return extractTLSClientHelloSNI(buf), buf, nil
}

// RealityLabDomainStatus tracks live test hits per domain in the active test lab.
type RealityLabDomainStatus struct {
	Domain string `json:"domain"`
	Link   string `json:"link"`
	Hits   int64  `json:"hits"`
}

// RealityLabStatus describes the active temporary REALITY SNI-mux test server.
type RealityLabStatus struct {
	Running    bool                     `json:"running"`
	Port       int                      `json:"port"`
	PublicHost string                   `json:"publicHost,omitempty"`
	SubPath    string                   `json:"subPath,omitempty"`
	StartedAt  int64                    `json:"startedAt,omitempty"`
	ExpiresAt  int64                    `json:"expiresAt,omitempty"`
	Domains    []RealityLabDomainStatus `json:"domains"`
}

type realityLabRoute struct {
	domain   string
	loopPort int
	link     string
	hits     atomic.Int64
}

type realityLabSession struct {
	token      string
	port       int
	publicHost string
	subPath    string
	startedAt  int64
	expiresAt  int64
	listener   stdnet.Listener
	xrayProc   *xray.Process
	configPath string
	timer      *time.Timer
	routes     map[string]*realityLabRoute
	ordered    []*realityLabRoute
	fallback   *realityLabRoute
}

var realityLabState struct {
	mu      sync.Mutex
	current *realityLabSession
}

func randomHexToken(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func reserveLoopbackPorts(count int) ([]int, error) {
	lns := make([]stdnet.Listener, 0, count)
	ports := make([]int, 0, count)
	for i := 0; i < count; i++ {
		ln, err := stdnet.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			for _, l := range lns {
				_ = l.Close()
			}
			return nil, err
		}
		lns = append(lns, ln)
		ports = append(ports, ln.Addr().(*stdnet.TCPAddr).Port)
	}
	for _, l := range lns {
		_ = l.Close()
	}
	return ports, nil
}

func buildRealityLabXrayConfig(uuidStr, privKey, shortID string, domains []string, loopPorts []int) *xray.Config {
	inbounds := make([]xray.InboundConfig, 0, len(domains))
	for i, domain := range domains {
		settingsJSON, _ := json.Marshal(map[string]any{
			"clients": []map[string]any{
				{
					"id":   uuidStr,
					"flow": "xtls-rprx-vision",
				},
			},
			"decryption": "none",
		})
		streamJSON, _ := json.Marshal(map[string]any{
			"network":  "tcp",
			"security": "reality",
			"realitySettings": map[string]any{
				"show":        false,
				"xver":        0,
				"target":      stdnet.JoinHostPort(domain, "443"),
				"serverNames": []string{domain},
				"privateKey":  privKey,
				"shortIds":    []string{shortID},
			},
		})
		inbounds = append(inbounds, xray.InboundConfig{
			Tag:            fmt.Sprintf("rw-%d", i),
			Listen:         json_util.RawMessage(`"127.0.0.1"`),
			Port:           loopPorts[i],
			Protocol:       "vless",
			Settings:       json_util.RawMessage(settingsJSON),
			StreamSettings: json_util.RawMessage(streamJSON),
		})
	}

	outboundsJSON, _ := json.Marshal([]map[string]any{
		{"tag": "direct", "protocol": "freedom"},
	})
	routingJSON, _ := json.Marshal(map[string]any{
		"domainStrategy": "AsIs",
		"rules": []map[string]any{
			{
				"type":        "field",
				"network":     "tcp,udp",
				"outboundTag": "direct",
			},
		},
	})
	logJSON, _ := json.Marshal(map[string]any{
		"loglevel": "warning",
		"access":   "none",
		"error":    "none",
		"dnsLog":   false,
	})

	return &xray.Config{
		LogConfig:       json_util.RawMessage(logJSON),
		InboundConfigs:  inbounds,
		OutboundConfigs: json_util.RawMessage(outboundsJSON),
		RouterConfig:    json_util.RawMessage(routingJSON),
		Policy:          json_util.RawMessage(`{}`),
		Stats:           json_util.RawMessage(`{}`),
	}
}

func buildRealityLabVlessLink(uuidStr, host string, port int, pubKey, sni, shortID string, index int) string {
	u := url.URL{
		Scheme: "vless",
		User:   url.User(uuidStr),
		Host:   stdnet.JoinHostPort(host, strconv.Itoa(port)),
	}
	q := u.Query()
	q.Set("type", "tcp")
	q.Set("encryption", "none")
	q.Set("security", "reality")
	q.Set("pbk", pubKey)
	q.Set("fp", "chrome")
	q.Set("sni", sni)
	q.Set("sid", shortID)
	q.Set("spx", "/")
	q.Set("flow", "xtls-rprx-vision")
	u.RawQuery = q.Encode()
	u.Fragment = fmt.Sprintf("TEST-%02d-%s", index+1, sni)
	return u.String()
}

// StartRealityLab launches an isolated temporary Xray + SNI multiplexer on the chosen port
// so the admin can test multiple candidate REALITY SNIs from Iran via one temporary subscription link.
func (s *ServerService) StartRealityLab(domains []string, port int, publicHost string) (RealityLabStatus, error) {
	cleaned := dedupeDomains(domains)
	if len(cleaned) == 0 {
		return RealityLabStatus{}, fmt.Errorf("select at least 1 domain to start the live test lab")
	}
	if len(cleaned) > 40 {
		cleaned = cleaned[:40]
	}
	if port <= 0 || port > 65535 {
		return RealityLabStatus{}, fmt.Errorf("invalid test port: %d", port)
	}
	host := strings.TrimSpace(publicHost)
	if host == "" {
		host = strings.TrimSpace(GetServerIPv4())
	}
	if host == "" || host == "N/A" {
		return RealityLabStatus{}, fmt.Errorf("could not detect server address; please provide Server Address")
	}

	// Stop any previous lab first so port reuse (e.g. restarting on same port) works cleanly.
	StopRealityLab()

	pubLn, err := stdnet.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return RealityLabStatus{}, fmt.Errorf("port %d is unavailable (%v) — pick another free port such as 8443 or 2096", port, err)
	}

	cleanupOnErr := func() { _ = pubLn.Close() }

	keyAny, err := s.GetNewX25519Cert()
	if err != nil {
		cleanupOnErr()
		return RealityLabStatus{}, fmt.Errorf("failed to generate temporary X25519 keys: %w", err)
	}
	keyMap, _ := keyAny.(map[string]any)
	privKey, _ := keyMap["privateKey"].(string)
	pubKey, _ := keyMap["publicKey"].(string)
	if privKey == "" || pubKey == "" {
		cleanupOnErr()
		return RealityLabStatus{}, fmt.Errorf("temporary X25519 key generation returned empty keys")
	}

	loopPorts, err := reserveLoopbackPorts(len(cleaned))
	if err != nil {
		cleanupOnErr()
		return RealityLabStatus{}, fmt.Errorf("failed to allocate loopback ports: %w", err)
	}

	uuidStr := uuid.NewString()
	shortID := randomHexToken(4)
	token := randomHexToken(16)

	cfg := buildRealityLabXrayConfig(uuidStr, privKey, shortID, cleaned, loopPorts)
	cfgPath, err := createTestConfigPath()
	if err != nil {
		cleanupOnErr()
		return RealityLabStatus{}, fmt.Errorf("failed to create temporary config path: %w", err)
	}
	proc := xray.NewTestProcess(cfg, cfgPath)
	if err := proc.Start(); err != nil {
		_ = os.Remove(cfgPath)
		cleanupOnErr()
		return RealityLabStatus{}, fmt.Errorf("failed to start temporary Xray lab process: %w", err)
	}

	if err := waitForPort(loopPorts[0], 4*time.Second); err != nil {
		reason := fmt.Sprintf("temporary Xray failed to listen: %v", err)
		if !proc.IsRunning() {
			reason = fmt.Sprintf("temporary Xray exited: %s", proc.GetResult())
		}
		_ = proc.Stop()
		_ = os.Remove(cfgPath)
		cleanupOnErr()
		return RealityLabStatus{}, fmt.Errorf("%s", reason)
	}

	now := time.Now()
	routes := make(map[string]*realityLabRoute, len(cleaned))
	ordered := make([]*realityLabRoute, 0, len(cleaned))
	for i, d := range cleaned {
		rt := &realityLabRoute{
			domain:   d,
			loopPort: loopPorts[i],
			link:     buildRealityLabVlessLink(uuidStr, host, port, pubKey, d, shortID, i),
		}
		routes[d] = rt
		ordered = append(ordered, rt)
	}

	sess := &realityLabSession{
		token:      token,
		port:       port,
		publicHost: host,
		subPath:    "reality-test/" + token,
		startedAt:  now.UnixMilli(),
		expiresAt:  now.Add(2 * time.Hour).UnixMilli(),
		listener:   pubLn,
		xrayProc:   proc,
		configPath: cfgPath,
		routes:     routes,
		ordered:    ordered,
		fallback:   ordered[0],
	}
	sess.timer = time.AfterFunc(2*time.Hour, func() {
		realityLabState.mu.Lock()
		if realityLabState.current == sess {
			realityLabState.current = nil
			realityLabState.mu.Unlock()
			closeRealityLabSession(sess)
			return
		}
		realityLabState.mu.Unlock()
	})

	realityLabState.mu.Lock()
	realityLabState.current = sess
	realityLabState.mu.Unlock()

	go serveRealityLabMux(sess)
	logger.Infof("RealityLab: started on :%d (%d candidate SNIs)", port, len(cleaned))
	return snapshotRealityLabStatus(sess), nil
}

func serveRealityLabMux(sess *realityLabSession) {
	for {
		conn, err := sess.listener.Accept()
		if err != nil {
			return
		}
		go handleRealityLabConn(sess, conn)
	}
}

func handleRealityLabConn(sess *realityLabSession, clientConn stdnet.Conn) {
	defer clientConn.Close()

	sni, peeked, err := peekClientHelloSNI(clientConn)
	if err != nil && len(peeked) == 0 {
		return
	}

	targetRoute := sess.routes[sni]
	if targetRoute == nil {
		targetRoute = sess.fallback
	} else {
		targetRoute.hits.Add(1)
	}

	upstream, err := stdnet.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", targetRoute.loopPort), 4*time.Second)
	if err != nil {
		return
	}
	defer upstream.Close()

	if len(peeked) > 0 {
		if _, werr := upstream.Write(peeked); werr != nil {
			return
		}
	}

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, clientConn)
		if tc, ok := upstream.(*stdnet.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, upstream)
		if tc, ok := clientConn.(*stdnet.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

func closeRealityLabSession(sess *realityLabSession) {
	if sess == nil {
		return
	}
	if sess.timer != nil {
		sess.timer.Stop()
	}
	if sess.listener != nil {
		_ = sess.listener.Close()
	}
	if sess.xrayProc != nil && sess.xrayProc.IsRunning() {
		_ = sess.xrayProc.Stop()
	}
	if sess.configPath != "" {
		_ = os.Remove(sess.configPath)
	}
}

func snapshotRealityLabStatus(sess *realityLabSession) RealityLabStatus {
	if sess == nil {
		return RealityLabStatus{Domains: []RealityLabDomainStatus{}}
	}
	list := make([]RealityLabDomainStatus, 0, len(sess.ordered))
	for _, r := range sess.ordered {
		list = append(list, RealityLabDomainStatus{
			Domain: r.domain,
			Link:   r.link,
			Hits:   r.hits.Load(),
		})
	}
	return RealityLabStatus{
		Running:    true,
		Port:       sess.port,
		PublicHost: sess.publicHost,
		SubPath:    sess.subPath,
		StartedAt:  sess.startedAt,
		ExpiresAt:  sess.expiresAt,
		Domains:    list,
	}
}

// GetRealityLabStatus returns status and per-SNI hit counts for the active temporary lab.
func (s *ServerService) GetRealityLabStatus() RealityLabStatus {
	realityLabState.mu.Lock()
	sess := realityLabState.current
	realityLabState.mu.Unlock()
	return snapshotRealityLabStatus(sess)
}

// StopRealityLab tears down the temporary Reality test listener and Xray process cleanly.
func StopRealityLab() RealityLabStatus {
	realityLabState.mu.Lock()
	sess := realityLabState.current
	realityLabState.current = nil
	realityLabState.mu.Unlock()
	if sess != nil {
		closeRealityLabSession(sess)
		logger.Info("RealityLab: stopped")
	}
	return RealityLabStatus{Domains: []RealityLabDomainStatus{}}
}

// StopRealityLab exposes StopRealityLab on ServerService for controller calls.
func (s *ServerService) StopRealityLab() RealityLabStatus {
	return StopRealityLab()
}

// GetRealityLabSubscription renders the temporary test subscription payload if token matches.
func GetRealityLabSubscription(token string, raw bool) (string, bool) {
	realityLabState.mu.Lock()
	sess := realityLabState.current
	realityLabState.mu.Unlock()
	if sess == nil || token == "" || sess.token == "" {
		return "", false
	}
	if subtle.ConstantTimeCompare([]byte(token), []byte(sess.token)) != 1 {
		return "", false
	}
	links := make([]string, 0, len(sess.ordered))
	for _, r := range sess.ordered {
		links = append(links, r.link)
	}
	joined := strings.Join(links, "\n")
	if raw {
		return joined, true
	}
	return base64.StdEncoding.EncodeToString([]byte(joined)), true
}
