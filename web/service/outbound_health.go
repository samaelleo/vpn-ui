package service

import (
	"encoding/json"
	"net"
	"sort"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// OrphanedTunnelInfo describes a managed VPN or SSH outbound tunnel that exists
// in panel settings (and may still hold a kernel interface / local IP) even
// though it has no row in the Xray Outbounds table.
type OrphanedTunnelInfo struct {
	Tag    string   `json:"tag"`
	Type   string   `json:"type"` // "vpn" or "ssh"
	Kind   string   `json:"kind"` // e.g. "wireguard", "openvpn", "ssh"
	Remark string   `json:"remark,omitempty"`
	Iface  string   `json:"iface,omitempty"`
	Enable bool     `json:"enable"`
	Port   int      `json:"port,omitempty"`
	Addrs  []string `json:"addrs,omitempty"`
}

// OutboundIpConflict reports a local IP assigned to a host VPN outbound
// interface (wgo*, ovpnc-*, etc.) that collides with an inbound client's
// assigned VPN IP (or inbound /24 pool).
type OutboundIpConflict struct {
	IP              string `json:"ip"`
	OutboundTag     string `json:"outboundTag"`
	OutboundIface   string `json:"outboundIface"`
	InboundId       int    `json:"inboundId"`
	InboundRemark   string `json:"inboundRemark"`
	InboundProtocol string `json:"inboundProtocol"`
	ClientEmail     string `json:"clientEmail,omitempty"`
}

// OutboundHealthReport summarizes orphaned backend tunnels and local IP
// collisions between VPN outbounds and VPN inbounds.
type OutboundHealthReport struct {
	OrphanedTunnels []OrphanedTunnelInfo `json:"orphanedTunnels"`
	IpConflicts     []OutboundIpConflict `json:"ipConflicts"`
}

func templateOutboundTagsSet(templateJSON string) map[string]bool {
	tags := make(map[string]bool)
	unwrapped := UnwrapXrayTemplateConfig(templateJSON)
	if strings.TrimSpace(unwrapped) == "" {
		return tags
	}
	var tpl struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(unwrapped), &tpl); err != nil {
		return tags
	}
	for _, ob := range tpl.Outbounds {
		if tag, _ := ob["tag"].(string); tag != "" {
			tags[tag] = true
		}
	}
	return tags
}

func stripIPMask(addr string) string {
	addr = strings.TrimSpace(addr)
	if idx := strings.IndexByte(addr, '/'); idx >= 0 {
		addr = addr[:idx]
	}
	return addr
}

func buildOutboundHealthReport(
	templateTags map[string]bool,
	vpnList []VpnOutboundConfig,
	sshList []SshOutboundConfig,
	inbounds []*model.Inbound,
	vpnMap map[string][]string,
	ifaceAddrs func(string) []string,
) OutboundHealthReport {
	report := OutboundHealthReport{
		OrphanedTunnels: []OrphanedTunnelInfo{},
		IpConflicts:     []OutboundIpConflict{},
	}

	type activeOb struct {
		tag   string
		iface string
		ips   []string
	}
	var activeObs []activeOb

	for _, v := range vpnList {
		var addrs []string
		if v.Enable && v.Iface != "" && ifaceAddrs != nil {
			for _, raw := range ifaceAddrs(v.Iface) {
				if ip := stripIPMask(raw); ip != "" {
					if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() != nil {
						addrs = append(addrs, ip)
					}
				}
			}
			sort.Strings(addrs)
		}
		if !templateTags[v.Tag] {
			report.OrphanedTunnels = append(report.OrphanedTunnels, OrphanedTunnelInfo{
				Tag:    v.Tag,
				Type:   "vpn",
				Kind:   v.Kind,
				Remark: v.Remark,
				Iface:  v.Iface,
				Enable: v.Enable,
				Addrs:  addrs,
			})
		}
		if v.Enable && v.Iface != "" && len(addrs) > 0 {
			activeObs = append(activeObs, activeOb{
				tag:   v.Tag,
				iface: v.Iface,
				ips:   addrs,
			})
		}
	}

	for _, sh := range sshList {
		if !templateTags[sh.Tag] {
			report.OrphanedTunnels = append(report.OrphanedTunnels, OrphanedTunnelInfo{
				Tag:    sh.Tag,
				Type:   "ssh",
				Kind:   "ssh",
				Port:   sh.SocksPort,
				Enable: true,
			})
		}
	}

	sort.Slice(report.OrphanedTunnels, func(i, j int) bool {
		return report.OrphanedTunnels[i].Tag < report.OrphanedTunnels[j].Tag
	})

	if len(activeObs) == 0 || len(inbounds) == 0 {
		return report
	}

	inboundSvc := &InboundService{}
	seenConflict := make(map[string]bool)

	for _, ib := range inbounds {
		if ib == nil || !ib.Enable || !isVpnProtocol(ib.Protocol) {
			continue
		}
		ranges := inboundRanges(ib)
		subnets := subnetsOf(ranges)
		mine := subnetSet(subnets)
		if ib.Protocol == model.OPENVPN {
			for _, s := range subnets {
				mine[mirrorOvpnSubnet(s)] = true
			}
		}

		// Map each assigned client IP inside this inbound to its email.
		ipOwner := make(map[string]string)
		if clients, err := inboundSvc.GetClients(ib); err == nil {
			for _, cl := range clients {
				if cl.Email == "" {
					continue
				}
				for _, addr := range addressesInSubnets(vpnMap[cl.Email], mine) {
					ipOwner[stripIPMask(addr)] = cl.Email
				}
			}
		}

		for _, ob := range activeObs {
			for _, ip := range ob.ips {
				owner := ipOwner[ip]
				if owner == "" {
					continue
				}
				key := ip + "|" + ob.tag + "|" + owner
				if seenConflict[key] {
					continue
				}
				seenConflict[key] = true
				report.IpConflicts = append(report.IpConflicts, OutboundIpConflict{
					IP:              ip,
					OutboundTag:     ob.tag,
					OutboundIface:   ob.iface,
					InboundId:       ib.Id,
					InboundRemark:   ib.Remark,
					InboundProtocol: string(ib.Protocol),
					ClientEmail:     owner,
				})
			}
		}
	}

	sort.Slice(report.IpConflicts, func(i, j int) bool {
		if report.IpConflicts[i].IP != report.IpConflicts[j].IP {
			return report.IpConflicts[i].IP < report.IpConflicts[j].IP
		}
		return report.IpConflicts[i].OutboundTag < report.IpConflicts[j].OutboundTag
	})

	return report
}

// CheckOutboundHealth inspects the live Xray template, managed VPN/SSH
// outbounds, and active VPN inbounds to surface orphaned tunnels and local IP
// collisions directly in the Outbounds UI.
func CheckOutboundHealth() OutboundHealthReport {
	rawTpl, _ := (&SettingService{}).GetXrayConfigTemplate()
	templateTags := templateOutboundTagsSet(rawTpl)
	vpnList := (&VpnOutboundService{}).List()
	sshList := (&SshOutboundService{}).List()
	inbounds, _ := (&InboundService{}).GetAllInbounds()
	vpnMap := BuildVpnEmailToIPMap()
	ifaceAddrs := func(name string) []string {
		raw := vpnOutIfaceLocalAddrs(name)
		out := make([]string, 0, len(raw))
		for _, a := range raw {
			out = append(out, a.String())
		}
		return out
	}
	return buildOutboundHealthReport(templateTags, vpnList, sshList, inbounds, vpnMap, ifaceAddrs)
}
