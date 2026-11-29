package service

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// VpnOutAddresses is an optional interface implemented by VPN outbound drivers whose
// local tunnel IP address(es) are configured statically in settings rather than
// assigned dynamically by the remote server at connect time.
type VpnOutAddresses interface {
	LocalAddrs(cfg VpnOutboundConfig) []netip.Addr
}

// VpnOutDuplicateIPError reports that a VPN outbound's tunnel address overlaps an IP
// already owned by a panel VPN inbound or another VPN outbound.
type VpnOutDuplicateIPError struct {
	IP          string
	SourceKind  string // "inbound" or "outbound"
	SourceName  string // inbound remark/#id or outbound tag
	SourceProto string // inbound protocol or outbound kind
}

func (e *VpnOutDuplicateIPError) Error() string {
	return fmt.Sprintf("duplicate tunnel IP %s: already used by %s %q (%s)",
		e.IP, e.SourceKind, e.SourceName, e.SourceProto)
}

type vpnOutOwnedBlock struct {
	prefix      netip.Prefix
	sourceKind  string
	sourceName  string
	sourceProto string
}

var vpnOutLoadVpnInbounds = func() ([]*model.Inbound, error) {
	db := database.GetDB()
	if db == nil {
		return nil, nil
	}
	var inbounds []*model.Inbound
	err := db.Where("protocol IN ?",
		[]string{"l2tp", "pptp", "openvpn", "openconnect", "sstp", "ikev2", "wg-c", "awg", "gre"}).
		Find(&inbounds).Error
	return inbounds, err
}

// vpnOutDriverLocalAddrs extracts any statically configured local tunnel IPs from cfg.
func vpnOutDriverLocalAddrs(drv VpnOutDriver, cfg VpnOutboundConfig) []netip.Addr {
	if drv == nil {
		return nil
	}
	a, ok := drv.(VpnOutAddresses)
	if !ok {
		return nil
	}
	return vpnOutDedupAddrs(a.LocalAddrs(cfg))
}

// vpnOutIfaceLocalAddrs reads the live IP addresses currently assigned on iface.
func vpnOutIfaceLocalAddrs(iface string) []netip.Addr {
	if strings.TrimSpace(iface) == "" {
		return nil
	}
	ips, err := vpnOutIfaceAddrs(iface)
	if err != nil {
		return nil
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if addr, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, addr.Unmap())
		}
	}
	return vpnOutDedupAddrs(out)
}

func vpnOutDedupAddrs(addrs []netip.Addr) []netip.Addr {
	seen := make(map[netip.Addr]bool, len(addrs))
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		a = a.Unmap()
		if !vpnOutComparableAddr(a) || seen[a] {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	return out
}

func vpnOutComparableAddr(a netip.Addr) bool {
	return a.IsValid() && !a.IsUnspecified() && !a.IsLinkLocalUnicast() && !a.IsMulticast()
}

func vpnOutParseHostAddr(spec string) (netip.Addr, bool) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return netip.Addr{}, false
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Addr{}, false
		}
		return p.Addr().Unmap(), true
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func vpnOutParseHostOrCIDRPrefix(spec string) (netip.Prefix, bool) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return netip.Prefix{}, false
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, false
		}
		p = p.Masked()
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()), true
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), true
}

func vpnOutHostPrefixOfAddr(a netip.Addr) (netip.Prefix, bool) {
	a = a.Unmap()
	if !vpnOutComparableAddr(a) {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, a.BitLen()), true
}

func vpnInboundDisplayName(ib *model.Inbound) string {
	if r := strings.TrimSpace(ib.Remark); r != "" {
		return r
	}
	return fmt.Sprintf("#%d", ib.Id)
}

func vpnOutInboundGatewaySubnets(ib *model.Inbound) []string {
	subs := subnetsOf(inboundRanges(ib))
	if ib.Protocol == model.OPENVPN {
		seen := subnetSet(subs)
		for _, s := range append([]string(nil), subs...) {
			m := mirrorOvpnSubnet(s)
			if m != "" && !seen[m] {
				seen[m] = true
				subs = append(subs, m)
			}
		}
	}
	return subs
}

func vpnOutAppendInboundBlocks(ib *model.Inbound, out []vpnOutOwnedBlock) []vpnOutOwnedBlock {
	if ib == nil || !isVpnProtocol(ib.Protocol) {
		return out
	}
	name := vpnInboundDisplayName(ib)
	proto := string(ib.Protocol)

	// Gateway IP(s) held by the inbound's server interface (.1 per /24, plus custom localIp for PPP).
	for _, sub := range vpnOutInboundGatewaySubnets(ib) {
		if sub == "" {
			continue
		}
		if p, ok := vpnOutParseHostOrCIDRPrefix(sub + ".1"); ok && vpnOutComparableAddr(p.Addr()) {
			out = append(out, vpnOutOwnedBlock{
				prefix:      p,
				sourceKind:  "inbound",
				sourceName:  name,
				sourceProto: proto,
			})
		}
	}
	if ib.Protocol == model.L2TP || ib.Protocol == model.PPTP {
		var raw struct {
			LocalIp string `json:"localIp"`
		}
		if json.Unmarshal([]byte(ib.Settings), &raw) == nil {
			if p, ok := vpnOutParseHostOrCIDRPrefix(raw.LocalIp); ok && vpnOutComparableAddr(p.Addr()) {
				out = append(out, vpnOutOwnedBlock{
					prefix:      p,
					sourceKind:  "inbound",
					sourceName:  name,
					sourceProto: proto,
				})
			}
		}
	}

	// Allocated client IP(s) and client blocks (e.g. wg-c/awg/gre blocks or ikev2 pools).
	appendInboundClientAddrs(ib, func(_ string, spec string) {
		if p, ok := vpnOutParseHostOrCIDRPrefix(spec); ok && vpnOutComparableAddr(p.Addr()) {
			out = append(out, vpnOutOwnedBlock{
				prefix:      p,
				sourceKind:  "inbound",
				sourceName:  name,
				sourceProto: proto,
			})
		}
	})
	return out
}

func vpnOutCollectConflictBlocks(excludeTag string, allOutbounds []VpnOutboundConfig) []vpnOutOwnedBlock {
	var out []vpnOutOwnedBlock
	if inbounds, err := vpnOutLoadVpnInbounds(); err == nil {
		for _, ib := range inbounds {
			out = vpnOutAppendInboundBlocks(ib, out)
		}
	}

	for _, other := range allOutbounds {
		if other.Tag == excludeTag {
			continue
		}
		// Inactive outbounds don't bind kernel `local` entries, so skip disabled tunnels.
		if !other.Enable {
			continue
		}
		drv, _ := vpnOutDriverFor(other.Kind)
		seen := map[netip.Addr]bool{}
		for _, a := range vpnOutDriverLocalAddrs(drv, other) {
			if p, ok := vpnOutHostPrefixOfAddr(a); ok && !seen[a] {
				seen[a] = true
				out = append(out, vpnOutOwnedBlock{
					prefix:      p,
					sourceKind:  "outbound",
					sourceName:  other.Tag,
					sourceProto: other.Kind,
				})
			}
		}
		for _, a := range vpnOutIfaceLocalAddrs(other.Iface) {
			if p, ok := vpnOutHostPrefixOfAddr(a); ok && !seen[a] {
				seen[a] = true
				out = append(out, vpnOutOwnedBlock{
					prefix:      p,
					sourceKind:  "outbound",
					sourceName:  other.Tag,
					sourceProto: other.Kind,
				})
			}
		}
	}
	return out
}

// vpnOutCheckDuplicateIP verifies none of addrs conflicts with any panel VPN inbound IP/block
// or another active VPN outbound's tunnel IP.
func vpnOutCheckDuplicateIP(addrs []netip.Addr, excludeTag string, allOutbounds []VpnOutboundConfig) error {
	clean := vpnOutDedupAddrs(addrs)
	if len(clean) == 0 {
		return nil
	}
	blocks := vpnOutCollectConflictBlocks(excludeTag, allOutbounds)
	for _, addr := range clean {
		for _, b := range blocks {
			if b.prefix.Contains(addr) {
				return &VpnOutDuplicateIPError{
					IP:          addr.String(),
					SourceKind:  b.sourceKind,
					SourceName:  b.sourceName,
					SourceProto: b.sourceProto,
				}
			}
		}
	}
	return nil
}
