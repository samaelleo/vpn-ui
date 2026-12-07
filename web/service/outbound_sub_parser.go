package service

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// ParsedSubOutbound holds a parsed external share link normalized into Xray outbound JSON.
type ParsedSubOutbound struct {
	RawLink      string
	Fingerprint  string
	Remark       string
	Protocol     string
	Address      string
	Port         int
	OutboundJSON string
}

var supportedShareSchemes = []string{
	"vless://",
	"vmess://",
	"trojan://",
	"ss://",
	"hy2://",
	"hysteria2://",
	"hysteria://",
	"tuic://",
	"anytls://",
	"socks://",
	"socks5://",
	"wireguard://",
	"wg://",
}

func hasShareScheme(line string) bool {
	low := strings.ToLower(strings.TrimSpace(line))
	for _, s := range supportedShareSchemes {
		if strings.HasPrefix(low, s) {
			return true
		}
	}
	return false
}

func decodeBase64Flexible(s string) ([]byte, error) {
	cleaned := strings.TrimSpace(strings.TrimPrefix(s, "\ufeff"))
	cleaned = strings.NewReplacer("\r", "", "\n", "", " ", "").Replace(cleaned)
	if cleaned == "" {
		return nil, errors.New("empty base64")
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if b, err := enc.DecodeString(cleaned); err == nil {
			return b, nil
		}
	}
	// Try adding '=' padding for StdEncoding / URLEncoding.
	if rem := len(cleaned) % 4; rem != 0 {
		padded := cleaned + strings.Repeat("=", 4-rem)
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
			if b, err := enc.DecodeString(padded); err == nil {
				return b, nil
			}
		}
	}
	return nil, errors.New("invalid base64 payload")
}

// SplitSubscriptionLinks accepts either plain-text lines of share links or a
// Base64-encoded subscription body and returns normalized supported share links.
func SplitSubscriptionLinks(body string) []string {
	text := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if text == "" {
		return nil
	}

	extractLines := func(src string) []string {
		src = strings.ReplaceAll(src, "\r\n", "\n")
		var links []string
		for _, line := range strings.Split(src, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
				continue
			}
			if hasShareScheme(line) {
				links = append(links, line)
			}
		}
		return links
	}

	if links := extractLines(text); len(links) > 0 {
		return links
	}
	if decoded, err := decodeBase64Flexible(text); err == nil {
		return extractLines(string(decoded))
	}
	return nil
}

func linkFingerprint(raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(sum[:])
}

// ParseShareLinkToOutbound converts a share link (vless, vmess, trojan, ss,
// hysteria2, tuic, anytls, socks, wireguard) into a valid Xray outbound config.
func ParseShareLinkToOutbound(rawLink string) (*ParsedSubOutbound, error) {
	rawLink = strings.TrimSpace(rawLink)
	idx := strings.Index(rawLink, "://")
	if idx <= 0 {
		return nil, errors.New("missing URL scheme")
	}
	scheme := strings.ToLower(rawLink[:idx])
	var parsed *ParsedSubOutbound
	var err error

	switch scheme {
	case "vmess":
		parsed, err = parseVmessLink(rawLink)
	case "vless", "trojan", "anytls":
		parsed, err = parseParamProxyLink(rawLink, scheme)
	case "ss":
		parsed, err = parseShadowsocksLink(rawLink)
	case "hy2", "hysteria2", "hysteria":
		parsed, err = parseHysteriaLink(rawLink)
	case "tuic":
		parsed, err = parseTuicLink(rawLink)
	case "socks", "socks5":
		parsed, err = parseSocksLink(rawLink)
	case "wireguard", "wg":
		parsed, err = parseWireguardLink(rawLink)
	default:
		return nil, fmt.Errorf("unsupported scheme %q", scheme)
	}
	if err != nil {
		return nil, err
	}
	parsed.RawLink = rawLink
	parsed.Fingerprint = linkFingerprint(rawLink)
	return parsed, nil
}

func stripIPv6Brackets(host string) string {
	host = strings.TrimSpace(host)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		return host[1 : len(host)-1]
	}
	return host
}

func unescapeOrRaw(s string) string {
	if decoded, err := url.QueryUnescape(strings.ReplaceAll(s, "+", "%2B")); err == nil {
		return decoded
	}
	if decoded, err := url.PathUnescape(s); err == nil {
		return decoded
	}
	return s
}

func parsePortOrDefault(portStr string, def int) int {
	if portStr == "" {
		return def
	}
	p, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || p < 1 || p > 65535 {
		return def
	}
	return p
}

func splitCsvTrimmed(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func buildStreamSettingsFromParams(network, security string, params url.Values, fallbackHost string) map[string]any {
	if network == "" || network == "none" {
		network = "tcp"
	}
	if security == "" {
		security = "none"
	}
	stream := map[string]any{
		"network":  network,
		"security": security,
	}

	headerType := params.Get("headerType")
	host := params.Get("host")
	path := params.Get("path")
	mode := params.Get("mode")

	switch network {
	case "tcp":
		tcp := map[string]any{}
		if headerType == "http" {
			hosts := splitCsvTrimmed(host)
			paths := []string{"/"}
			if path != "" {
				paths = splitCsvTrimmed(path)
			}
			tcp["header"] = map[string]any{
				"type": "http",
				"request": map[string]any{
					"path": paths,
					"headers": map[string]any{
						"Host": hosts,
					},
				},
			}
		} else {
			tcp["header"] = map[string]any{"type": "none"}
		}
		stream["tcpSettings"] = tcp
	case "ws":
		ws := map[string]any{}
		if path != "" {
			ws["path"] = path
		} else {
			ws["path"] = "/"
		}
		if host != "" {
			ws["host"] = host
		}
		stream["wsSettings"] = ws
	case "httpupgrade":
		hu := map[string]any{}
		if path != "" {
			hu["path"] = path
		} else {
			hu["path"] = "/"
		}
		if host != "" {
			hu["host"] = host
		}
		stream["httpupgradeSettings"] = hu
	case "grpc":
		grpc := map[string]any{
			"serviceName": params.Get("serviceName"),
			"multiMode":   mode == "multi",
		}
		if auth := params.Get("authority"); auth != "" {
			grpc["authority"] = auth
		}
		stream["grpcSettings"] = grpc
	case "xhttp", "splithttp":
		stream["network"] = "xhttp"
		xh := map[string]any{}
		if path != "" {
			xh["path"] = path
		}
		if host != "" {
			xh["host"] = host
		}
		if mode != "" {
			xh["mode"] = mode
		}
		if extraRaw := params.Get("extra"); extraRaw != "" {
			var extraMap map[string]any
			if json.Unmarshal([]byte(extraRaw), &extraMap) == nil {
				for k, v := range extraMap {
					xh[k] = v
				}
			}
		}
		stream["xhttpSettings"] = xh
	case "kcp":
		kcp := map[string]any{}
		if headerType != "" {
			kcp["header"] = map[string]any{"type": headerType}
		}
		if seed := params.Get("seed"); seed != "" {
			kcp["seed"] = seed
		} else if path != "" {
			kcp["seed"] = path
		}
		stream["kcpSettings"] = kcp
	}

	switch strings.ToLower(security) {
	case "tls":
		tls := map[string]any{}
		sni := params.Get("sni")
		if sni == "" && host != "" && !strings.Contains(host, ",") {
			sni = host
		}
		if sni != "" {
			tls["serverName"] = sni
		} else if fallbackHost != "" {
			tls["serverName"] = fallbackHost
		}
		if alpn := params.Get("alpn"); alpn != "" {
			tls["alpn"] = splitCsvTrimmed(alpn)
		}
		if fp := params.Get("fp"); fp != "" && fp != "none" {
			tls["fingerprint"] = fp
		}
		if allowInsecure := strings.ToLower(params.Get("allowInsecure")); allowInsecure == "1" || allowInsecure == "true" {
			tls["allowInsecure"] = true
		} else if insecure := strings.ToLower(params.Get("insecure")); insecure == "1" || insecure == "true" {
			tls["allowInsecure"] = true
		}
		if ech := params.Get("ech"); ech != "" {
			tls["echConfigList"] = ech
		}
		stream["tlsSettings"] = tls
	case "reality":
		reality := map[string]any{
			"publicKey": params.Get("pbk"),
			"shortId":   params.Get("sid"),
		}
		if sni := params.Get("sni"); sni != "" {
			reality["serverName"] = sni
		}
		if fp := params.Get("fp"); fp != "" && fp != "none" {
			reality["fingerprint"] = fp
		}
		if spx := params.Get("spx"); spx != "" {
			reality["spiderX"] = spx
		}
		if pqv := params.Get("pqv"); pqv != "" {
			reality["mldsa65Verify"] = pqv
		}
		stream["realitySettings"] = reality
	}

	return stream
}

func marshalOutboundDoc(protocol string, settings, stream map[string]any) (string, error) {
	doc := map[string]any{
		"tag":      "proxy",
		"protocol": protocol,
		"settings": settings,
	}
	if stream != nil {
		doc["streamSettings"] = stream
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func jsonValueAsString(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var n float64
	if json.Unmarshal(raw, &n) == nil {
		return strconv.FormatInt(int64(n), 10)
	}
	return strings.Trim(string(raw), `"`)
}

func parseVmessLink(rawLink string) (*ParsedSubOutbound, error) {
	payload := strings.TrimPrefix(rawLink, "vmess://")
	if idx := strings.Index(payload, "#"); idx >= 0 {
		payload = payload[:idx]
	}
	decoded, err := decodeBase64Flexible(payload)
	if err != nil {
		// Also support query-style vmess://uuid@host:port?...
		if strings.Contains(payload, "@") {
			return parseParamProxyLink(rawLink, "vmess")
		}
		return nil, fmt.Errorf("decode vmess base64: %w", err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(decoded, &m); err != nil {
		return nil, fmt.Errorf("decode vmess json: %w", err)
	}
	addr := stripIPv6Brackets(jsonValueAsString(m["add"]))
	port := parsePortOrDefault(jsonValueAsString(m["port"]), 0)
	id := strings.TrimSpace(jsonValueAsString(m["id"]))
	if addr == "" || port == 0 || id == "" {
		return nil, errors.New("vmess missing address, port, or id")
	}
	scy := jsonValueAsString(m["scy"])
	if scy == "" {
		scy = "auto"
	}
	netType := strings.ToLower(jsonValueAsString(m["net"]))
	if netType == "" {
		netType = "tcp"
	}
	tlsType := strings.ToLower(jsonValueAsString(m["tls"]))
	if tlsType == "" {
		tlsType = "none"
	}
	params := url.Values{}
	if ht := jsonValueAsString(m["type"]); ht != "" {
		params.Set("headerType", ht)
	}
	if h := jsonValueAsString(m["host"]); h != "" {
		params.Set("host", h)
	}
	if p := jsonValueAsString(m["path"]); p != "" {
		params.Set("path", p)
		params.Set("serviceName", p)
	}
	if sni := jsonValueAsString(m["sni"]); sni != "" {
		params.Set("sni", sni)
	}
	if fp := jsonValueAsString(m["fp"]); fp != "" {
		params.Set("fp", fp)
	}
	if alpn := jsonValueAsString(m["alpn"]); alpn != "" {
		params.Set("alpn", alpn)
	}
	if auth := jsonValueAsString(m["authority"]); auth != "" {
		params.Set("authority", auth)
	}
	if mode := jsonValueAsString(m["mode"]); mode != "" {
		params.Set("mode", mode)
	}
	if ext, ok := m["extra"]; ok && len(ext) > 0 && string(ext) != "null" {
		if ext[0] == '"' {
			params.Set("extra", jsonValueAsString(ext))
		} else {
			params.Set("extra", string(ext))
		}
	}

	settings := map[string]any{
		"vnext": []any{
			map[string]any{
				"address": addr,
				"port":    port,
				"users": []any{
					map[string]any{
						"id":       id,
						"security": scy,
					},
				},
			},
		},
	}
	stream := buildStreamSettingsFromParams(netType, tlsType, params, addr)
	outJSON, err := marshalOutboundDoc("vmess", settings, stream)
	if err != nil {
		return nil, err
	}
	remark := strings.TrimSpace(jsonValueAsString(m["ps"]))
	if remark == "" {
		remark = fmt.Sprintf("vmess-%s:%d", addr, port)
	}
	return &ParsedSubOutbound{
		Remark:       remark,
		Protocol:     "vmess",
		Address:      addr,
		Port:         port,
		OutboundJSON: outJSON,
	}, nil
}

func parseParamProxyLink(rawLink, protocol string) (*ParsedSubOutbound, error) {
	u, err := url.Parse(rawLink)
	if err != nil {
		return nil, err
	}
	addr := stripIPv6Brackets(u.Hostname())
	port := parsePortOrDefault(u.Port(), 443)
	if addr == "" || port == 0 {
		return nil, errors.New("missing host or port")
	}
	params := u.Query()
	user := ""
	if u.User != nil {
		user = unescapeOrRaw(u.User.Username())
	}
	if user == "" {
		return nil, errors.New("missing user credential")
	}

	netType := strings.ToLower(params.Get("type"))
	sec := strings.ToLower(params.Get("security"))
	stream := buildStreamSettingsFromParams(netType, sec, params, "")

	var settings map[string]any
	switch protocol {
	case "vless":
		enc := params.Get("encryption")
		if enc == "" {
			enc = "none"
		}
		usr := map[string]any{
			"id":         user,
			"encryption": enc,
		}
		if flow := params.Get("flow"); flow != "" {
			usr["flow"] = flow
		}
		settings = map[string]any{
			"vnext": []any{
				map[string]any{
					"address": addr,
					"port":    port,
					"users":   []any{usr},
				},
			},
		}
	case "vmess":
		scy := params.Get("encryption")
		if scy == "" {
			scy = "auto"
		}
		settings = map[string]any{
			"vnext": []any{
				map[string]any{
					"address": addr,
					"port":    port,
					"users": []any{
						map[string]any{
							"id":       user,
							"security": scy,
						},
					},
				},
			},
		}
	case "trojan":
		settings = map[string]any{
			"servers": []any{
				map[string]any{
					"address":  addr,
					"port":     port,
					"password": user,
				},
			},
		}
	case "anytls":
		settings = map[string]any{
			"servers": []any{
				map[string]any{
					"address":  addr,
					"port":     port,
					"password": user,
				},
			},
		}
	default:
		return nil, fmt.Errorf("unsupported protocol %q", protocol)
	}

	outJSON, err := marshalOutboundDoc(protocol, settings, stream)
	if err != nil {
		return nil, err
	}
	remark := strings.TrimSpace(unescapeOrRaw(u.Fragment))
	if remark == "" {
		remark = fmt.Sprintf("%s-%s:%d", protocol, addr, port)
	}
	return &ParsedSubOutbound{
		Remark:       remark,
		Protocol:     protocol,
		Address:      addr,
		Port:         port,
		OutboundJSON: outJSON,
	}, nil
}

func parseShadowsocksLink(rawLink string) (*ParsedSubOutbound, error) {
	rest := strings.TrimPrefix(rawLink, "ss://")
	remark := ""
	if hashIdx := strings.Index(rest, "#"); hashIdx >= 0 {
		remark = strings.TrimSpace(unescapeOrRaw(rest[hashIdx+1:]))
		rest = rest[:hashIdx]
	}

	// Handle legacy full-base64: ss://base64(method:password@host:port)
	if !strings.Contains(rest, "@") {
		queryPart := ""
		if qIdx := strings.Index(rest, "?"); qIdx >= 0 {
			queryPart = rest[qIdx:]
			rest = rest[:qIdx]
		}
		if decoded, err := decodeBase64Flexible(rest); err == nil {
			rest = string(decoded) + queryPart
		}
	}

	u, err := url.Parse("ss://" + rest)
	if err != nil {
		return nil, err
	}
	addr := stripIPv6Brackets(u.Hostname())
	port := parsePortOrDefault(u.Port(), 0)
	if addr == "" || port == 0 || u.User == nil {
		return nil, errors.New("invalid shadowsocks link")
	}

	rawUser := u.User.Username()
	password, hasPass := u.User.Password()
	method := ""
	if hasPass {
		method = unescapeOrRaw(rawUser)
		password = unescapeOrRaw(password)
	} else {
		creds := unescapeOrRaw(rawUser)
		if !strings.Contains(creds, ":") {
			if decoded, err := decodeBase64Flexible(rawUser); err == nil {
				creds = string(decoded)
			}
		}
		m, p, ok := strings.Cut(creds, ":")
		if !ok || m == "" {
			return nil, errors.New("invalid shadowsocks userinfo")
		}
		method, password = m, p
	}

	params := u.Query()
	stream := buildStreamSettingsFromParams(params.Get("type"), params.Get("security"), params, "")
	settings := map[string]any{
		"servers": []any{
			map[string]any{
				"address":  addr,
				"port":     port,
				"method":   method,
				"password": password,
				"uot":      true,
			},
		},
	}
	outJSON, err := marshalOutboundDoc("shadowsocks", settings, stream)
	if err != nil {
		return nil, err
	}
	if remark == "" {
		remark = fmt.Sprintf("ss-%s:%d", addr, port)
	}
	return &ParsedSubOutbound{
		Remark:       remark,
		Protocol:     "shadowsocks",
		Address:      addr,
		Port:         port,
		OutboundJSON: outJSON,
	}, nil
}

func parseHysteriaLink(rawLink string) (*ParsedSubOutbound, error) {
	u, err := url.Parse(rawLink)
	if err != nil {
		return nil, err
	}
	addr := stripIPv6Brackets(u.Hostname())
	port := parsePortOrDefault(u.Port(), 443)
	if addr == "" || port == 0 || u.User == nil {
		return nil, errors.New("invalid hysteria link")
	}
	auth := unescapeOrRaw(u.User.Username())
	if pass, ok := u.User.Password(); ok && pass != "" {
		auth = auth + ":" + unescapeOrRaw(pass)
	}
	params := u.Query()
	hySettings := map[string]any{
		"version": 2,
		"auth":    auth,
	}
	if cong := params.Get("congestion"); cong != "" {
		hySettings["congestion"] = cong
	}
	if up := params.Get("up"); up != "" {
		hySettings["up"] = up
	}
	if down := params.Get("down"); down != "" {
		hySettings["down"] = down
	}

	sec := "tls"
	if sni := params.Get("sni"); sni == "" {
		params.Set("sni", addr)
	}
	if params.Get("insecure") == "1" || params.Get("allowInsecure") == "1" {
		params.Set("allowInsecure", "true")
	}
	stream := buildStreamSettingsFromParams("hysteria", sec, params, addr)
	stream["hysteriaSettings"] = hySettings

	settings := map[string]any{
		"version": 2,
		"address": addr,
		"port":    port,
	}
	outJSON, err := marshalOutboundDoc("hysteria", settings, stream)
	if err != nil {
		return nil, err
	}
	remark := strings.TrimSpace(unescapeOrRaw(u.Fragment))
	if remark == "" {
		remark = fmt.Sprintf("hysteria-%s:%d", addr, port)
	}
	return &ParsedSubOutbound{
		Remark:       remark,
		Protocol:     "hysteria",
		Address:      addr,
		Port:         port,
		OutboundJSON: outJSON,
	}, nil
}

func parseTuicLink(rawLink string) (*ParsedSubOutbound, error) {
	u, err := url.Parse(rawLink)
	if err != nil {
		return nil, err
	}
	addr := stripIPv6Brackets(u.Hostname())
	port := parsePortOrDefault(u.Port(), 443)
	if addr == "" || port == 0 || u.User == nil {
		return nil, errors.New("invalid tuic link")
	}
	uuid := unescapeOrRaw(u.User.Username())
	pass, _ := u.User.Password()
	pass = unescapeOrRaw(pass)
	if uuid == "" || pass == "" {
		return nil, errors.New("tuic link requires uuid and password")
	}
	params := u.Query()
	if params.Get("alpn") == "" {
		params.Set("alpn", "h3")
	}
	stream := buildStreamSettingsFromParams("tcp", "tls", params, addr)
	cc := params.Get("congestion_control")
	if cc == "" {
		cc = "cubic"
	}
	udpMode := params.Get("udp_relay_mode")
	if udpMode == "" {
		udpMode = "native"
	}
	settings := map[string]any{
		"address":           addr,
		"port":              port,
		"uuid":              uuid,
		"password":          pass,
		"congestionControl": cc,
		"udpRelayMode":      udpMode,
	}
	outJSON, err := marshalOutboundDoc("tuic", settings, stream)
	if err != nil {
		return nil, err
	}
	remark := strings.TrimSpace(unescapeOrRaw(u.Fragment))
	if remark == "" {
		remark = fmt.Sprintf("tuic-%s:%d", addr, port)
	}
	return &ParsedSubOutbound{
		Remark:       remark,
		Protocol:     "tuic",
		Address:      addr,
		Port:         port,
		OutboundJSON: outJSON,
	}, nil
}

func parseSocksLink(rawLink string) (*ParsedSubOutbound, error) {
	u, err := url.Parse(rawLink)
	if err != nil {
		return nil, err
	}
	addr := stripIPv6Brackets(u.Hostname())
	port := parsePortOrDefault(u.Port(), 1080)
	if addr == "" || port == 0 {
		return nil, errors.New("invalid socks link")
	}
	srv := map[string]any{
		"address": addr,
		"port":    port,
	}
	if u.User != nil {
		user := unescapeOrRaw(u.User.Username())
		pass, _ := u.User.Password()
		pass = unescapeOrRaw(pass)
		// Support base64 user:pass used by v2rayN socks://base64(user:pass)@host:port
		if pass == "" && user != "" {
			if decoded, err := decodeBase64Flexible(user); err == nil && strings.Contains(string(decoded), ":") {
				uPart, pPart, _ := strings.Cut(string(decoded), ":")
				user, pass = uPart, pPart
			}
		}
		if user != "" {
			srv["users"] = []any{
				map[string]any{"user": user, "pass": pass},
			}
		}
	}
	outJSON, err := marshalOutboundDoc("socks", map[string]any{"servers": []any{srv}}, nil)
	if err != nil {
		return nil, err
	}
	remark := strings.TrimSpace(unescapeOrRaw(u.Fragment))
	if remark == "" {
		remark = fmt.Sprintf("socks-%s:%d", addr, port)
	}
	return &ParsedSubOutbound{
		Remark:       remark,
		Protocol:     "socks",
		Address:      addr,
		Port:         port,
		OutboundJSON: outJSON,
	}, nil
}

func parseWireguardLink(rawLink string) (*ParsedSubOutbound, error) {
	u, err := url.Parse(rawLink)
	if err != nil {
		return nil, err
	}
	addr := stripIPv6Brackets(u.Hostname())
	port := parsePortOrDefault(u.Port(), 51820)
	if addr == "" || port == 0 || u.User == nil {
		return nil, errors.New("invalid wireguard link")
	}
	secretKey := unescapeOrRaw(u.User.Username())
	params := u.Query()
	pubKey := params.Get("publickey")
	if pubKey == "" {
		pubKey = params.Get("publicKey")
	}
	if secretKey == "" || pubKey == "" {
		return nil, errors.New("wireguard link missing private/public key")
	}
	localAddrs := splitCsvTrimmed(params.Get("address"))
	if len(localAddrs) == 0 {
		localAddrs = []string{"10.0.0.2/32"}
	}
	peer := map[string]any{
		"endpoint":  fmt.Sprintf("%s:%d", u.Hostname(), port),
		"publicKey": pubKey,
	}
	if psk := params.Get("presharedkey"); psk != "" {
		peer["preSharedKey"] = psk
	}
	settings := map[string]any{
		"secretKey":   secretKey,
		"address":     localAddrs,
		"noKernelTun": true,
		"peers":       []any{peer},
	}
	if mtu := parsePortOrDefault(params.Get("mtu"), 0); mtu > 0 {
		settings["mtu"] = mtu
	}
	outJSON, err := marshalOutboundDoc("wireguard", settings, nil)
	if err != nil {
		return nil, err
	}
	remark := strings.TrimSpace(unescapeOrRaw(u.Fragment))
	if remark == "" {
		remark = fmt.Sprintf("wg-%s:%d", addr, port)
	}
	return &ParsedSubOutbound{
		Remark:       remark,
		Protocol:     "wireguard",
		Address:      addr,
		Port:         port,
		OutboundJSON: outJSON,
	}, nil
}
