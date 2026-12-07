package service

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ExitIPMeta describes geographic and network ownership metadata for a discovered exit IP.
type ExitIPMeta struct {
	CountryCode string `json:"countryCode"`
	Datacenter  string `json:"datacenter"`
	Asn         string `json:"asn"`
}

type cachedExitIPMeta struct {
	meta      ExitIPMeta
	expiresAt time.Time
}

type ipMetaInFlight struct {
	done chan struct{}
	meta ExitIPMeta
}

var exitIPMetaCache = struct {
	mu       sync.Mutex
	entries  map[string]cachedExitIPMeta
	inflight map[string]*ipMetaInFlight
}{
	entries:  make(map[string]cachedExitIPMeta),
	inflight: make(map[string]*ipMetaInFlight),
}

const exitIPMetaTTL = 24 * time.Hour

var exitIPMetaHTTPClient = &http.Client{
	Timeout: 5 * time.Second,
}

var exitIPMetaLookupFn = fetchExitIPMetaFromProviders

// LookupExitIPMeta returns cached country code, datacenter/org name, and ASN for
// an exit IP address, deduplicating concurrent lookups for identical IPs.
func LookupExitIPMeta(ipStr string) ExitIPMeta {
	ipStr = strings.TrimSpace(ipStr)
	parsed := net.ParseIP(ipStr)
	if parsed == nil || parsed.IsLoopback() || parsed.IsPrivate() || parsed.IsUnspecified() {
		return ExitIPMeta{}
	}
	key := parsed.String()

	exitIPMetaCache.mu.Lock()
	if c, ok := exitIPMetaCache.entries[key]; ok && time.Now().Before(c.expiresAt) {
		exitIPMetaCache.mu.Unlock()
		return c.meta
	}
	if call, busy := exitIPMetaCache.inflight[key]; busy {
		exitIPMetaCache.mu.Unlock()
		<-call.done
		return call.meta
	}
	call := &ipMetaInFlight{done: make(chan struct{})}
	exitIPMetaCache.inflight[key] = call
	exitIPMetaCache.mu.Unlock()

	meta := exitIPMetaLookupFn(key)

	exitIPMetaCache.mu.Lock()
	if meta.Datacenter != "" || meta.CountryCode != "" || meta.Asn != "" {
		exitIPMetaCache.entries[key] = cachedExitIPMeta{
			meta:      meta,
			expiresAt: time.Now().Add(exitIPMetaTTL),
		}
	}
	call.meta = meta
	close(call.done)
	delete(exitIPMetaCache.inflight, key)
	exitIPMetaCache.mu.Unlock()

	return meta
}

func formatDatacenterLabel(org, isp, asn string) (dc string, asnOut string) {
	org = strings.TrimSpace(org)
	isp = strings.TrimSpace(isp)
	asn = strings.TrimSpace(asn)
	if org != "" {
		dc = org
	} else {
		dc = isp
	}
	if asn != "" && !strings.HasPrefix(strings.ToUpper(asn), "AS") {
		asn = "AS" + asn
	}
	return dc, asn
}

func fetchExitIPMetaFromProviders(ip string) ExitIPMeta {
	if meta, ok := fetchIpWhoIs(ip); ok {
		return meta
	}
	if meta, ok := fetchIpApiCom(ip); ok {
		return meta
	}
	return ExitIPMeta{}
}

func fetchIpWhoIs(ip string) (ExitIPMeta, bool) {
	resp, err := exitIPMetaHTTPClient.Get("https://ipwho.is/" + ip)
	if err != nil {
		return ExitIPMeta{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ExitIPMeta{}, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return ExitIPMeta{}, false
	}
	var payload struct {
		Success     bool   `json:"success"`
		CountryCode string `json:"country_code"`
		Connection  struct {
			Asn int    `json:"asn"`
			Org string `json:"org"`
			Isp string `json:"isp"`
		} `json:"connection"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || !payload.Success {
		return ExitIPMeta{}, false
	}
	asnStr := ""
	if payload.Connection.Asn > 0 {
		asnStr = fmt.Sprintf("AS%d", payload.Connection.Asn)
	}
	dc, asnOut := formatDatacenterLabel(payload.Connection.Org, payload.Connection.Isp, asnStr)
	return ExitIPMeta{
		CountryCode: strings.ToUpper(strings.TrimSpace(payload.CountryCode)),
		Datacenter:  dc,
		Asn:         asnOut,
	}, true
}

func fetchIpApiCom(ip string) (ExitIPMeta, bool) {
	resp, err := exitIPMetaHTTPClient.Get("http://ip-api.com/json/" + ip + "?fields=status,countryCode,isp,org,as")
	if err != nil {
		return ExitIPMeta{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ExitIPMeta{}, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return ExitIPMeta{}, false
	}
	var payload struct {
		Status      string `json:"status"`
		CountryCode string `json:"countryCode"`
		Isp         string `json:"isp"`
		Org         string `json:"org"`
		As          string `json:"as"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || payload.Status != "success" {
		return ExitIPMeta{}, false
	}
	asnToken := ""
	if f := strings.Fields(payload.As); len(f) > 0 && strings.HasPrefix(strings.ToUpper(f[0]), "AS") {
		asnToken = strings.ToUpper(f[0])
	}
	dc, asnOut := formatDatacenterLabel(payload.Org, payload.Isp, asnToken)
	return ExitIPMeta{
		CountryCode: strings.ToUpper(strings.TrimSpace(payload.CountryCode)),
		Datacenter:  dc,
		Asn:         asnOut,
	}, true
}
