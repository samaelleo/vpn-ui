package service

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/xtls/xray-core/app/router"
	"google.golang.org/protobuf/proto"
)

// SmartDnsPresetInfo describes a selectable domain category shown in the inbound form.
type SmartDnsPresetInfo struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
}

var smartDnsPresetCatalog = []SmartDnsPresetInfo{
	{
		ID:   "ai",
		Name: "AI Tools (ChatGPT, Gemini, Claude, Cursor, ...)",
		Domains: []string{
			"geosite:openai",
			"openai.com",
			"chatgpt.com",
			"oaistatic.com",
			"oaiusercontent.com",
			"auth0.com",
			"anthropic.com",
			"claude.ai",
			"gemini.google.com",
			"generativelanguage.googleapis.com",
			"aistudio.google.com",
			"makersuite.google.com",
			"alkalimakersuite-pa.clients6.google.com",
			"bard.google.com",
			"perplexity.ai",
			"cursor.sh",
			"cursor.com",
			"cursor-cdn.com",
			"huggingface.co",
			"groq.com",
			"mistral.ai",
			"poe.com",
			"copilot.microsoft.com",
		},
	},
	{
		ID:   "dev",
		Name: "Developer & Cloud (Docker, Android SDK, JetBrains, Copilot, ...)",
		Domains: []string{
			"docker.io",
			"docker.com",
			"registry-1.docker.io",
			"auth.docker.io",
			"production.cloudflare.docker.com",
			"ghcr.io",
			"gcr.io",
			"quay.io",
			"dl.google.com",
			"developer.android.com",
			"maven.google.com",
			"jetbrains.com",
			"plugins.jetbrains.com",
			"registry.npmjs.org",
			"pypi.org",
			"files.pythonhosted.org",
			"proxy.golang.org",
			"sum.golang.org",
			"api.githubcopilot.com",
			"copilot-proxy.githubusercontent.com",
			"vercel.com",
			"supabase.com",
		},
	},
	{
		ID:   "streaming",
		Name: "Streaming & Media (Spotify, YouTube Music, Netflix, Disney+, Twitch)",
		Domains: []string{
			"geosite:spotify",
			"geosite:netflix",
			"spotify.com",
			"scdn.co",
			"spotifycdn.com",
			"music.youtube.com",
			"netflix.com",
			"nflxvideo.net",
			"nflximg.net",
			"disneyplus.com",
			"bamgrid.com",
			"twitch.tv",
			"ttvnw.net",
			"soundcloud.com",
			"sndcdn.com",
		},
	},
	{
		ID:   "gaming",
		Name: "Gaming (PlayStation, Xbox, Steam, Epic, Riot, Battle.net)",
		Domains: []string{
			"steampowered.com",
			"steamcommunity.com",
			"steamstatic.com",
			"epicgames.com",
			"unrealengine.com",
			"playstation.com",
			"playstation.net",
			"sonyentertainmentnetwork.com",
			"xboxlive.com",
			"xbox.com",
			"riotgames.com",
			"playvalorant.com",
			"leagueoflegends.com",
			"blizzard.com",
			"battle.net",
			"ea.com",
			"origin.com",
			"ubisoft.com",
		},
	},
	{
		ID:   "social",
		Name: "Social & Community (Discord, X/Twitter, Reddit, Threads)",
		Domains: []string{
			"discord.com",
			"discordapp.com",
			"discord.gg",
			"discord.media",
			"x.com",
			"twitter.com",
			"twimg.com",
			"reddit.com",
			"redd.it",
			"redditmedia.com",
			"threads.net",
		},
	},
	{
		ID:      "all",
		Name:    "All Traffic Except Bypass (*)",
		Domains: []string{"*"},
	},
}

// GetSmartDnsPresets returns the catalog of built-in domain preset bundles.
func GetSmartDnsPresets() []SmartDnsPresetInfo {
	out := make([]SmartDnsPresetInfo, len(smartDnsPresetCatalog))
	copy(out, smartDnsPresetCatalog)
	return out
}

func presetDomainsForID(id string) []string {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, p := range smartDnsPresetCatalog {
		if p.ID == id {
			return p.Domains
		}
	}
	return nil
}

// --- compiled domain rule matcher ------------------------------------------------

type smartDnsCompiledList struct {
	wild     bool
	full     map[string]struct{}
	suffix   []string
	keywords []string
	regex    []*regexp.Regexp
}

func (l *smartDnsCompiledList) empty() bool {
	return l == nil || (!l.wild && len(l.full) == 0 && len(l.suffix) == 0 && len(l.keywords) == 0 && len(l.regex) == 0)
}

func (l *smartDnsCompiledList) matches(fqdn string) bool {
	if l == nil || l.empty() {
		return false
	}
	if l.wild {
		return true
	}
	if _, ok := l.full[fqdn]; ok {
		return true
	}
	for _, s := range l.suffix {
		if fqdn == s || strings.HasSuffix(fqdn, "."+s) {
			return true
		}
	}
	for _, kw := range l.keywords {
		if strings.Contains(fqdn, kw) {
			return true
		}
	}
	for _, re := range l.regex {
		if re.MatchString(fqdn) {
			return true
		}
	}
	return false
}

// smartDnsDomainMatcher decides whether a queried domain is bypassed or rewritten to replyIP.
type smartDnsDomainMatcher struct {
	bypass *smartDnsCompiledList
	match  *smartDnsCompiledList
}

func compileSmartDnsMatcher(presets, customDomains, bypassDomains, autoLocalDomains []string) *smartDnsDomainMatcher {
	var bypassRules []string
	bypassRules = append(bypassRules, "full:localhost", "domain:local", "domain:internal", "domain:arpa", "domain:lan", "domain:home.arpa")
	for _, d := range autoLocalDomains {
		d = normalizeDomainToken(d)
		if d != "" {
			bypassRules = append(bypassRules, d)
		}
	}
	bypassRules = append(bypassRules, bypassDomains...)

	var matchRules []string
	for _, p := range presets {
		matchRules = append(matchRules, presetDomainsForID(p)...)
	}
	matchRules = append(matchRules, customDomains...)

	return &smartDnsDomainMatcher{
		bypass: compileDomainRuleList(bypassRules),
		match:  compileDomainRuleList(matchRules),
	}
}

func (m *smartDnsDomainMatcher) ShouldIntercept(qname string) bool {
	if m == nil {
		return false
	}
	host := normalizeDomainToken(qname)
	if host == "" {
		return false
	}
	if m.bypass != nil && m.bypass.matches(host) {
		return false
	}
	return m.match != nil && m.match.matches(host)
}

func normalizeDomainToken(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimSuffix(s, ".")
	return s
}

func compileDomainRuleList(rules []string) *smartDnsCompiledList {
	out := &smartDnsCompiledList{
		full: map[string]struct{}{},
	}
	seenSuffix := map[string]struct{}{}
	seenKeyword := map[string]struct{}{}
	seenRegex := map[string]struct{}{}

	addSuffix := func(dom string) {
		dom = normalizeDomainToken(dom)
		dom = strings.TrimPrefix(dom, "*.")
		dom = strings.TrimPrefix(dom, ".")
		if dom == "" {
			return
		}
		if _, ok := seenSuffix[dom]; !ok {
			seenSuffix[dom] = struct{}{}
			out.suffix = append(out.suffix, dom)
		}
	}
	addFull := func(dom string) {
		dom = normalizeDomainToken(dom)
		if dom != "" {
			out.full[dom] = struct{}{}
		}
	}
	addKeyword := func(kw string) {
		kw = strings.TrimSpace(strings.ToLower(kw))
		if kw != "" {
			if _, ok := seenKeyword[kw]; !ok {
				seenKeyword[kw] = struct{}{}
				out.keywords = append(out.keywords, kw)
			}
		}
	}
	addRegex := func(pattern string) {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			return
		}
		if _, ok := seenRegex[pattern]; ok {
			return
		}
		if re, err := regexp.Compile(pattern); err == nil {
			seenRegex[pattern] = struct{}{}
			out.regex = append(out.regex, re)
		}
	}

	var addToken func(raw string)
	addToken = func(raw string) {
		tok := strings.TrimSpace(raw)
		if tok == "" || strings.HasPrefix(tok, "#") {
			return
		}
		low := strings.ToLower(tok)
		switch {
		case tok == "*" || tok == "*.*":
			out.wild = true
		case strings.HasPrefix(low, "full:"):
			addFull(tok[5:])
		case strings.HasPrefix(low, "domain:"):
			addSuffix(tok[7:])
		case strings.HasPrefix(low, "keyword:"):
			addKeyword(tok[8:])
		case strings.HasPrefix(low, "regexp:"):
			addRegex(tok[7:])
		case strings.HasPrefix(low, "geosite:"):
			for _, dom := range loadGeositeDomains("geosite.dat", tok[8:]) {
				applyRouterDomain(dom, addFull, addSuffix, addKeyword, addRegex)
			}
		case strings.HasPrefix(low, "ext:") || strings.HasPrefix(low, "ext-domain:"):
			rest := tok[4:]
			if strings.HasPrefix(low, "ext-domain:") {
				rest = tok[11:]
			}
			file, tag, ok := strings.Cut(rest, ":")
			if ok {
				for _, dom := range loadGeositeDomains(file, tag) {
					applyRouterDomain(dom, addFull, addSuffix, addKeyword, addRegex)
				}
			}
		default:
			addSuffix(tok)
		}
	}

	for _, r := range rules {
		for _, part := range splitDomainRuleLines(r) {
			addToken(part)
		}
	}
	sort.Strings(out.suffix)
	return out
}

func splitDomainRuleLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return r == '\n' || r == ','
	})
	return parts
}

func applyRouterDomain(d *router.Domain, addFull, addSuffix, addKeyword, addRegex func(string)) {
	if d == nil {
		return
	}
	val := d.GetValue()
	switch d.GetType() {
	case router.Domain_Full:
		addFull(val)
	case router.Domain_Domain:
		addSuffix(val)
	case router.Domain_Plain:
		addKeyword(val)
	case router.Domain_Regex:
		addRegex(val)
	}
}

// --- cached protobuf GeoSite loader ----------------------------------------------

type geoSiteCacheEntry struct {
	modUnixNano int64
	byTag       map[string][]*router.Domain
}

var geoSiteCache = struct {
	sync.RWMutex
	files map[string]geoSiteCacheEntry
}{
	files: map[string]geoSiteCacheEntry{},
}

func loadGeositeDomains(fileName, tag string) []*router.Domain {
	fileName = filepath.Base(strings.TrimSpace(fileName))
	tag = strings.ToUpper(strings.TrimSpace(tag))
	// Strip attribute filter if present (e.g. "google@cn" -> "GOOGLE")
	if base, _, ok := strings.Cut(tag, "@"); ok {
		tag = base
	}
	if fileName == "" || tag == "" {
		return nil
	}
	path, ok := resolveExoticGeofile(fileName)
	if !ok {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil
	}
	mtime := info.ModTime().UnixNano()

	geoSiteCache.RLock()
	cached, found := geoSiteCache.files[path]
	geoSiteCache.RUnlock()
	if found && cached.modUnixNano == mtime {
		return cached.byTag[tag]
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var list router.GeoSiteList
	if err := proto.Unmarshal(raw, &list); err != nil {
		return nil
	}
	byTag := make(map[string][]*router.Domain, len(list.GetEntry()))
	for _, entry := range list.GetEntry() {
		code := strings.ToUpper(strings.TrimSpace(entry.GetCountryCode()))
		if code != "" {
			byTag[code] = entry.GetDomain()
		}
	}

	geoSiteCache.Lock()
	geoSiteCache.files[path] = geoSiteCacheEntry{modUnixNano: mtime, byTag: byTag}
	geoSiteCache.Unlock()
	return byTag[tag]
}

// --- Core Settings -> Edit Config render / parse / validate ----------------------

func smartDnsConfigFileName(inboundId int) string {
	return fmt.Sprintf("smartdns-%d.conf", inboundId)
}

func renderSmartDnsConfigFile(inbound *model.Inbound, st *smartDnsSettings) string {
	var b strings.Builder
	label := fmt.Sprintf("inbound #%d", inbound.Id)
	if strings.TrimSpace(inbound.Remark) != "" {
		label = fmt.Sprintf("%s (#%d)", strings.TrimSpace(inbound.Remark), inbound.Id)
	}
	b.WriteString("# SmartDNS Gateway config for " + label + "\n")
	b.WriteString("# Managed by vpn-ui. Lines starting with # are comments.\n\n")
	b.WriteString("[settings]\n")
	b.WriteString("upstream = " + strings.TrimSpace(st.Upstream) + "\n")
	b.WriteString("reply_ip = " + strings.TrimSpace(st.ReplyIP) + "\n")
	b.WriteString("presets = " + strings.Join(st.Presets, ",") + "\n")
	b.WriteString("doh_domain = " + strings.TrimSpace(st.DohDomain) + "\n")
	b.WriteString("outbound_tag = " + strings.TrimSpace(st.OutboundTag) + "\n")
	b.WriteString("ip_ttl_hours = " + strconv.Itoa(st.effectiveTtlHours()) + "\n\n")

	b.WriteString("[domains]\n")
	if len(st.Domains) == 0 {
		b.WriteString("# example.com\n# *.openai.com\n# geosite:openai\n")
	} else {
		for _, d := range st.Domains {
			d = strings.TrimSpace(d)
			if d != "" {
				b.WriteString(d + "\n")
			}
		}
	}

	b.WriteString("\n[bypass]\n")
	if len(st.BypassDomains) == 0 {
		b.WriteString("# ext:geosite_IR.dat:ir\n# *.ir\n")
	} else {
		for _, d := range st.BypassDomains {
			d = strings.TrimSpace(d)
			if d != "" {
				b.WriteString(d + "\n")
			}
		}
	}
	return b.String()
}

func parseSmartDnsConfigText(text string, base *smartDnsSettings) (*smartDnsSettings, error) {
	out := *base
	// Replacing sections explicitly when present lets a Core Settings override remove rows cleanly.
	var domains, bypass []string
	var sawDomains, sawBypass bool
	section := "settings"
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for idx, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			switch sec {
			case "settings", "domains", "bypass":
				section = sec
				if sec == "domains" {
					sawDomains = true
				}
				if sec == "bypass" {
					sawBypass = true
				}
			default:
				return nil, fmt.Errorf("line %d: unknown section [%s]", idx+1, sec)
			}
			continue
		}

		switch section {
		case "settings":
			key, val, ok := strings.Cut(line, "=")
			if !ok {
				return nil, fmt.Errorf("line %d: expected key = value in [settings]", idx+1)
			}
			key = strings.ToLower(strings.TrimSpace(key))
			val = strings.TrimSpace(val)
			switch key {
			case "upstream":
				if val != "" {
					for _, rawSrv := range splitDomainRuleLines(strings.ReplaceAll(val, " ", ",")) {
						if err := validateUpstreamToken(rawSrv); err != nil {
							return nil, fmt.Errorf("line %d: invalid upstream %q: %v", idx+1, rawSrv, err)
						}
					}
				}
				out.Upstream = val
			case "reply_ip":
				if val != "" {
					ip := net.ParseIP(val)
					if ip == nil || ip.To4() == nil {
						return nil, fmt.Errorf("line %d: reply_ip must be an IPv4 address (got %q)", idx+1, val)
					}
				}
				out.ReplyIP = val
			case "presets":
				var list []string
				for _, p := range splitDomainRuleLines(val) {
					p = strings.ToLower(strings.TrimSpace(p))
					if p != "" {
						list = append(list, p)
					}
				}
				out.Presets = list
			case "doh_domain":
				out.DohDomain = val
			case "outbound_tag":
				out.OutboundTag = val
			case "ip_ttl_hours":
				n, err := strconv.Atoi(val)
				if err != nil || n < 0 {
					return nil, fmt.Errorf("line %d: ip_ttl_hours must be >= 0 (got %q)", idx+1, val)
				}
				out.IpTtlHours = &n
			default:
				return nil, fmt.Errorf("line %d: unknown setting %q", idx+1, key)
			}
		case "domains":
			if err := validateDomainRuleToken(line); err != nil {
				return nil, fmt.Errorf("line %d: %w", idx+1, err)
			}
			domains = append(domains, line)
		case "bypass":
			if err := validateDomainRuleToken(line); err != nil {
				return nil, fmt.Errorf("line %d: %w", idx+1, err)
			}
			bypass = append(bypass, line)
		}
	}
	if sawDomains {
		out.Domains = domains
	}
	if sawBypass {
		out.BypassDomains = bypass
	}
	return &out, nil
}

func validateUpstreamToken(raw string) error {
	p := strings.TrimSpace(raw)
	if p == "" {
		return nil
	}
	if strings.Contains(p, ":") {
		if ip := net.ParseIP(strings.Trim(p, "[]")); ip != nil {
			return nil
		}
		host, portStr, err := net.SplitHostPort(p)
		if err != nil {
			return err
		}
		if strings.TrimSpace(host) == "" {
			return fmt.Errorf("empty host")
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("port out of range 1-65535: %q", portStr)
		}
		return nil
	}
	if net.ParseIP(p) != nil {
		return nil
	}
	return fmt.Errorf("invalid IP/host:port %q", p)
}

func validateDomainRuleToken(tok string) error {
	low := strings.ToLower(strings.TrimSpace(tok))
	if strings.HasPrefix(low, "regexp:") {
		if _, err := regexp.Compile(tok[7:]); err != nil {
			return fmt.Errorf("invalid regexp %q: %v", tok[7:], err)
		}
	}
	return nil
}

func validateSmartDnsConfigFile(content string) error {
	base := &smartDnsSettings{}
	_, err := parseSmartDnsConfigText(content, base)
	return err
}
