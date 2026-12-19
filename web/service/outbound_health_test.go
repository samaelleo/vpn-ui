package service

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestBuildOutboundHealthReport_OrphansAndConflicts(t *testing.T) {
	templateTags := map[string]bool{
		"direct":     true,
		"elsalvador": true,
		"hz-ovpn":    true,
	}

	vpnList := []VpnOutboundConfig{
		{Tag: "elsalvador", Kind: "wireguard", Enable: true, Iface: "wgoba0ebfce"},
		{Tag: "tuntonlwg", Kind: "wireguard", Enable: true, Iface: "wgo74042d7d"},
		{Tag: "hz-ovpn", Kind: "openvpn", Enable: true, Iface: "ovpnc-hz-ovpn"},
		{Tag: "old-off", Kind: "openvpn", Enable: false, Iface: ""},
	}
	sshList := []SshOutboundConfig{
		{Tag: "orphan-ssh", SocksPort: 10888},
	}
	inbounds := []*model.Inbound{
		{
			Id:       3,
			Remark:   "wg-de",
			Protocol: model.WGC,
			Enable:   true,
			Settings: `{"ipRanges":["10.7.0.2-10.7.0.254"],"clients":[{"email":"alice","enable":true,"slot":0},{"email":"bob","enable":true,"slot":1}]}`,
		},
	}
	vpnMap := map[string][]string{
		"alice": {"10.7.0.2/32"},
		"bob":   {"10.7.0.3/32"},
	}
	ifaceAddrs := func(name string) []string {
		switch name {
		case "wgoba0ebfce":
			return []string{"100.75.130.255/32"}
		case "wgo74042d7d":
			return []string{"10.7.0.2/32"}
		case "ovpnc-hz-ovpn":
			return []string{"10.3.0.11/24"}
		default:
			return nil
		}
	}

	rep := buildOutboundHealthReport(templateTags, vpnList, sshList, inbounds, vpnMap, ifaceAddrs)

	// Expected orphans: old-off, orphan-ssh, tuntonlwg (sorted by tag)
	if len(rep.OrphanedTunnels) != 3 {
		t.Fatalf("got %d orphans, want 3: %+v", len(rep.OrphanedTunnels), rep.OrphanedTunnels)
	}
	if rep.OrphanedTunnels[0].Tag != "old-off" || rep.OrphanedTunnels[1].Tag != "orphan-ssh" || rep.OrphanedTunnels[2].Tag != "tuntonlwg" {
		t.Fatalf("unexpected orphan order/tags: %+v", rep.OrphanedTunnels)
	}
	if len(rep.OrphanedTunnels[2].Addrs) != 1 || rep.OrphanedTunnels[2].Addrs[0] != "10.7.0.2" {
		t.Fatalf("expected tuntonlwg addr 10.7.0.2, got %+v", rep.OrphanedTunnels[2].Addrs)
	}

	// Expected IP conflict: 10.7.0.2 between tuntonlwg (wgo74042d7d) and wg-de (alice)
	if len(rep.IpConflicts) != 1 {
		t.Fatalf("got %d IP conflicts, want 1: %+v", len(rep.IpConflicts), rep.IpConflicts)
	}
	c := rep.IpConflicts[0]
	if c.IP != "10.7.0.2" || c.OutboundTag != "tuntonlwg" || c.InboundId != 3 || c.ClientEmail != "alice" {
		t.Fatalf("unexpected IP conflict: %+v", c)
	}
}
