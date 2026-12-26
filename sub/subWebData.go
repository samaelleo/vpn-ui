package sub

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// VpnCredentialCard represents a human-readable connection box shown on the
// subscription web page for non-Xray protocols (L2TP/IPsec, IKEv2, Cisco
// OpenConnect, SSTP, PPTP, OpenVPN, SSH, MTProto) instead of synthetic
// trojan:// cards.
type VpnCredentialCard struct {
	Protocol string `json:"protocol"`
	Label    string `json:"label"`
	Remark   string `json:"remark,omitempty"`
	Server   string `json:"server"`
	Port     int    `json:"port,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	Psk      string `json:"psk,omitempty"`
	Secret   string `json:"secret,omitempty"`
	TgUrl    string `json:"tgUrl,omitempty"`
	ProxyUrl string `json:"proxyUrl,omitempty"`
	Hint     string `json:"hint,omitempty"`
}

// isWebXrayProtocol reports whether a protocol should appear in the
// "Individual Links" list on the browser subscription page. File-based VPNs
// (OpenVPN, WireGuard, AmneziaWG, GRE) appear under Config Files, and
// credential-based VPNs appear as structured VpnCredentialCards.
func isWebXrayProtocol(p model.Protocol) bool {
	switch p {
	case model.VMESS, model.VLESS, model.Trojan, model.Shadowsocks,
		model.Hysteria, model.Hysteria2, model.ANYTLS, model.TUIC, model.NAIVE:
		return true
	default:
		return false
	}
}

// GetWebViewLinksAndCards returns the Xray/proxy links and structured VPN
// credential cards for the browser HTML subscription page. Raw subscription
// endpoints for proxy apps continue using GetSubs unchanged.
func (s *SubService) GetWebViewLinksAndCards(subId string, host string) ([]string, []VpnCredentialCard) {
	s = s.forResponse()
	s.address = host
	s.datepicker = s.resolveDatepicker()

	inbounds, err := s.getInboundsBySubId(subId)
	if err != nil || len(inbounds) == 0 {
		return nil, nil
	}

	var webLinks []string
	var cards []VpnCredentialCard

	for _, inbound := range inbounds {
		clients, err := s.inboundService.GetClients(inbound)
		if err != nil || len(clients) == 0 {
			continue
		}
		if len(inbound.Listen) > 0 && inbound.Listen[0] == '@' {
			listen, port, streamSettings, err := s.getFallbackMaster(inbound.Listen, inbound.StreamSettings)
			if err == nil {
				inbound.Listen = listen
				inbound.Port = port
				inbound.StreamSettings = streamSettings
			}
		}

		for i := range clients {
			client := clients[i]
			if !client.Enable || client.SubID != subId {
				continue
			}

			if isWebXrayProtocol(inbound.Protocol) {
				if link := s.getLink(inbound, client.Email); link != "" {
					for _, line := range strings.Split(link, "\n") {
						line = strings.TrimSpace(line)
						if line != "" {
							webLinks = append(webLinks, line)
						}
					}
				}
				continue
			}

			switch inbound.Protocol {
			case model.L2TP, model.PPTP, model.OPENCONNECT, model.SSTP, model.IKEV2, model.OPENVPN, model.SSH, model.HTTPSPROXY, model.MTPROTO:
				tgUrl := ""
				if inbound.Protocol == model.MTPROTO {
					if rawTg := s.genMtprotoLink(inbound, client.Email); rawTg != "" {
						lines := strings.Split(rawTg, "\n")
						if len(lines) > 0 {
							tgUrl = strings.TrimSpace(lines[0])
						}
					}
				}
				cards = append(cards, buildVpnCredentialCards(inbound, &client, host, tgUrl)...)
			}
		}
	}

	return webLinks, cards
}

func buildVpnCredentialCards(inbound *model.Inbound, c *model.Client, fallbackHost string, tgUrl string) []VpnCredentialCard {
	if inbound == nil || c == nil {
		return nil
	}
	var settings map[string]any
	_ = json.Unmarshal([]byte(inbound.Settings), &settings)

	server := strings.TrimSpace(fallbackHost)
	if l := strings.TrimSpace(inbound.Listen); l != "" && l != "0.0.0.0" && l != "::" {
		server = l
	}

	label := webVpnProtocolLabel(inbound.Protocol, settings)
	username := strings.TrimSpace(c.ID)
	if username == "" && inbound.Protocol != model.MTPROTO {
		username = strings.TrimSpace(c.Email)
	}
	password := c.Password
	psk := ""
	secret := ""
	hint := ""

	switch inbound.Protocol {
	case model.L2TP:
		if en, _ := settings["ipsecEnable"].(bool); en {
			if v, _ := settings["ipsecPsk"].(string); strings.TrimSpace(v) != "" {
				psk = strings.TrimSpace(v)
			}
		}
	case model.IKEV2:
		mode, _ := settings["authMode"].(string)
		if mode == "psk" {
			if v, _ := settings["psk"].(string); strings.TrimSpace(v) != "" {
				psk = strings.TrimSpace(v)
			}
		} else {
			hint = "Android: IPSec Identifier = Username"
		}
	case model.MTPROTO:
		username = ""
		password = ""
		secret = c.Secret
	}

	type epItem struct {
		host   string
		port   int
		remark string
	}
	var endpoints []epItem
	if rawEps, ok := settings["externalProxy"].([]any); ok && len(rawEps) > 0 {
		for _, raw := range rawEps {
			epMap, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			dest, _ := epMap["dest"].(string)
			dest = strings.TrimSpace(dest)
			if dest == "" {
				continue
			}
			port := 0
			switch p := epMap["port"].(type) {
			case float64:
				port = int(p)
			case int:
				port = p
			}
			if port <= 0 {
				port = inbound.Port
			}
			rmk, _ := epMap["remark"].(string)
			endpoints = append(endpoints, epItem{host: dest, port: port, remark: strings.TrimSpace(rmk)})
		}
	}
	if len(endpoints) == 0 {
		endpoints = append(endpoints, epItem{host: server, port: inbound.Port})
	}

	cards := make([]VpnCredentialCard, 0, len(endpoints))
	for _, ep := range endpoints {
		remark := strings.TrimSpace(inbound.Remark)
		if ep.remark != "" {
			if remark != "" {
				remark = fmt.Sprintf("%s (%s)", remark, ep.remark)
			} else {
				remark = ep.remark
			}
		}

		// Show port only where the client app actually needs or accepts a custom port.
		displayPort := 0
		switch inbound.Protocol {
		case model.OPENCONNECT, model.SSTP, model.OPENVPN, model.SSH, model.HTTPSPROXY, model.MTPROTO:
			displayPort = ep.port
		}

		proxyUrl := ""
		if inbound.Protocol == model.HTTPSPROXY && username != "" && password != "" && ep.port > 0 {
			u := &url.URL{
				Scheme: "https",
				User:   url.UserPassword(username, password),
				Host:   fmt.Sprintf("%s:%d", ep.host, ep.port),
			}
			proxyUrl = u.String()
		}

		cards = append(cards, VpnCredentialCard{
			Protocol: string(inbound.Protocol),
			Label:    label,
			Remark:   remark,
			Server:   ep.host,
			Port:     displayPort,
			Username: username,
			Password: password,
			Psk:      psk,
			Secret:   secret,
			TgUrl:    tgUrl,
			ProxyUrl: proxyUrl,
			Hint:     hint,
		})
	}
	return cards
}

func webVpnProtocolLabel(p model.Protocol, settings map[string]any) string {
	switch p {
	case model.L2TP:
		if en, ok := settings["ipsecEnable"].(bool); ok && !en {
			return "L2TP"
		}
		return "L2TP / IPsec"
	case model.PPTP:
		return "PPTP"
	case model.OPENCONNECT:
		return "Cisco OpenConnect"
	case model.SSTP:
		return "SSTP"
	case model.IKEV2:
		return "IKEv2 / IPsec"
	case model.OPENVPN:
		return "OpenVPN"
	case model.SSH:
		return "SSH"
	case model.HTTPSPROXY:
		return "HTTPS Proxy"
	case model.MTPROTO:
		return "Telegram MTProto"
	default:
		return strings.ToUpper(string(p))
	}
}
