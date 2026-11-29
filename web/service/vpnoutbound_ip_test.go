package service

import (
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestVpnOutDriverLocalAddrs(t *testing.T) {
	t.Run("wireguard parses comma-separated IPv4 and IPv6 CIDRs", func(t *testing.T) {
		cfg := VpnOutboundConfig{
			Kind:     VpnOutWireguard,
			Settings: []byte(`{"address":"10.7.0.2/32, fd00::2/128"}`),
		}
		got := vpnOutDriverLocalAddrs(&wgOutDriver{}, cfg)
		want := []netip.Addr{
			netip.MustParseAddr("10.7.0.2"),
			netip.MustParseAddr("fd00::2"),
		}
		if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
			t.Fatalf("got %v, want %v", got, want)
		}
	})

	t.Run("awg reuses Address parsing", func(t *testing.T) {
		cfg := VpnOutboundConfig{
			Kind:     VpnOutAmneziaWG,
			Settings: []byte(`{"address":"192.168.169.136/24"}`),
		}
		got := vpnOutDriverLocalAddrs(&awgOutDriver{}, cfg)
		if len(got) != 1 || got[0] != netip.MustParseAddr("192.168.169.136") {
			t.Fatalf("got %v, want [192.168.169.136]", got)
		}
	})

	t.Run("gre extracts host IP from bare or prefixed address", func(t *testing.T) {
		cfg := VpnOutboundConfig{
			Kind:     VpnOutGre,
			Settings: []byte(`{"address":"10.9.1.5/30"}`),
		}
		got := vpnOutDriverLocalAddrs(greOutDriver{}, cfg)
		if len(got) != 1 || got[0] != netip.MustParseAddr("10.9.1.5") {
			t.Fatalf("got %v, want [10.9.1.5]", got)
		}
	})

	t.Run("ikev2 extracts LocalAddr only when configured", func(t *testing.T) {
		got := vpnOutDriverLocalAddrs(&ikev2OutDriver{}, VpnOutboundConfig{
			Kind:     VpnOutIKEv2,
			Settings: []byte(`{"localAddr":"10.6.0.4"}`),
		})
		if len(got) != 1 || got[0] != netip.MustParseAddr("10.6.0.4") {
			t.Fatalf("got %v, want [10.6.0.4]", got)
		}
		empty := vpnOutDriverLocalAddrs(&ikev2OutDriver{}, VpnOutboundConfig{
			Kind:     VpnOutIKEv2,
			Settings: []byte(`{}`),
		})
		if len(empty) != 0 {
			t.Fatalf("expected empty addrs when LocalAddr unset, got %v", empty)
		}
	})

	t.Run("openvpn extracts explicit ifconfig from profile or extra", func(t *testing.T) {
		cfg := VpnOutboundConfig{
			Kind: VpnOutOpenVPN,
			Settings: []byte(`{
				"profile": "# ifconfig 10.99.0.1 10.99.0.2\nclient\nifconfig 10.3.0.10 255.255.255.0\n",
				"extra": "ifconfig-ipv6 fd00:10::2/64 fd00:10::1"
			}`),
		}
		got := vpnOutDriverLocalAddrs(ovpnOutDriver{}, cfg)
		if len(got) != 2 || got[0] != netip.MustParseAddr("10.3.0.10") || got[1] != netip.MustParseAddr("fd00:10::2") {
			t.Fatalf("got %v, want [10.3.0.10 fd00:10::2]", got)
		}
	})
}

func TestVpnOutCheckDuplicateIP(t *testing.T) {
	origLoadInbounds := vpnOutLoadVpnInbounds
	origIfaceAddrs := vpnOutIfaceAddrs
	t.Cleanup(func() {
		vpnOutLoadVpnInbounds = origLoadInbounds
		vpnOutIfaceAddrs = origIfaceAddrs
	})

	inbounds := []*model.Inbound{
		{
			Id:       2,
			Remark:   "wg-de",
			Protocol: model.WGC,
			Enable:   true,
			Settings: `{"ipRanges":["10.7.0.2-10.7.0.254"],"clients":[{"email":"alice"},{"email":"bob"}]}`,
		},
		{
			Id:       4,
			Remark:   "Ovpn",
			Protocol: model.OPENVPN,
			Enable:   true,
			Settings: `{"udpEnable":true,"tcpEnable":true,"ipRanges":["10.2.0.2-10.2.0.254"],"clients":[{"email":"c1"},{"email":"c2"}]}`,
		},
		{
			Id:       7,
			Remark:   "wg-gw",
			Protocol: model.AWG,
			Enable:   false, // disabled inbound still reserves its configured client block
			Settings: `{"ipRanges":["10.8.7.2-10.8.7.254"],"userLimit":4,"clients":[{"email":"gw1"}]}`,
		},
		{
			Id:       9,
			Remark:   "l2tp-1",
			Protocol: model.L2TP,
			Enable:   true,
			Settings: `{"ipRanges":["10.0.9.2-10.0.9.254"],"localIp":"10.0.9.1","clients":[{"email":"l1"}]}`,
		},
	}
	vpnOutLoadVpnInbounds = func() ([]*model.Inbound, error) { return inbounds, nil }

	otherOutbounds := []VpnOutboundConfig{
		{
			Tag:      "wg-other",
			Kind:     VpnOutWireguard,
			Enable:   true,
			Iface:    "wgo12345678",
			Settings: []byte(`{"address":"10.20.80.24/32"}`),
		},
		{
			Tag:      "ov-other",
			Kind:     VpnOutOpenVPN,
			Enable:   true,
			Iface:    "ovpnc-ov",
			Settings: []byte(`{}`),
		},
		{
			Tag:      "ov-disabled",
			Kind:     VpnOutWireguard,
			Enable:   false,
			Iface:    "wgo00000000",
			Settings: []byte(`{"address":"10.55.55.55/32"}`),
		},
	}
	vpnOutIfaceAddrs = func(iface string) ([]net.IP, error) {
		switch iface {
		case "ovpnc-ov":
			return []net.IP{net.ParseIP("10.3.0.10")}, nil
		default:
			return nil, errors.New("no device")
		}
	}

	t.Run("rejects panel inbound gateway IP", func(t *testing.T) {
		err := vpnOutCheckDuplicateIP([]netip.Addr{netip.MustParseAddr("10.3.0.1")}, "new-tunnel", otherOutbounds)
		var dup *VpnOutDuplicateIPError
		if !errors.As(err, &dup) {
			t.Fatalf("err = %v, want *VpnOutDuplicateIPError", err)
		}
		if dup.IP != "10.3.0.1" || dup.SourceKind != "inbound" || dup.SourceName != "Ovpn" || dup.SourceProto != "openvpn" {
			t.Fatalf("unexpected dup = %+v", dup)
		}
	})

	t.Run("rejects panel inbound allocated client IP", func(t *testing.T) {
		err := vpnOutCheckDuplicateIP([]netip.Addr{netip.MustParseAddr("10.7.0.2")}, "new-wg", otherOutbounds)
		var dup *VpnOutDuplicateIPError
		if !errors.As(err, &dup) {
			t.Fatalf("err = %v, want *VpnOutDuplicateIPError", err)
		}
		if dup.IP != "10.7.0.2" || dup.SourceKind != "inbound" || dup.SourceName != "wg-de" || dup.SourceProto != "wg-c" {
			t.Fatalf("unexpected dup = %+v", dup)
		}
	})

	t.Run("rejects IP falling inside gateway client CIDR block", func(t *testing.T) {
		// slot 0 with userLimit=4 owns 10.8.7.4/30 (.4-.7)
		err := vpnOutCheckDuplicateIP([]netip.Addr{netip.MustParseAddr("10.8.7.6")}, "new-awg", otherOutbounds)
		var dup *VpnOutDuplicateIPError
		if !errors.As(err, &dup) {
			t.Fatalf("err = %v, want *VpnOutDuplicateIPError", err)
		}
		if dup.SourceName != "wg-gw" || dup.SourceProto != "awg" {
			t.Fatalf("unexpected dup = %+v", dup)
		}
	})

	t.Run("rejects duplicate IP against another active outbound", func(t *testing.T) {
		err := vpnOutCheckDuplicateIP([]netip.Addr{netip.MustParseAddr("10.20.80.24")}, "new-wg", otherOutbounds)
		var dup *VpnOutDuplicateIPError
		if !errors.As(err, &dup) {
			t.Fatalf("err = %v, want *VpnOutDuplicateIPError", err)
		}
		if dup.SourceKind != "outbound" || dup.SourceName != "wg-other" || dup.SourceProto != "wireguard" {
			t.Fatalf("unexpected dup = %+v", dup)
		}
	})

	t.Run("rejects duplicate IP against live dynamic outbound interface", func(t *testing.T) {
		err := vpnOutCheckDuplicateIP([]netip.Addr{netip.MustParseAddr("10.3.0.10")}, "new-ov", otherOutbounds)
		var dup *VpnOutDuplicateIPError
		if !errors.As(err, &dup) {
			t.Fatalf("err = %v, want *VpnOutDuplicateIPError", err)
		}
		if dup.SourceKind != "outbound" || dup.SourceName != "ov-other" || dup.SourceProto != "openvpn" {
			t.Fatalf("unexpected dup = %+v", dup)
		}
	})

	t.Run("allows editing same outbound without self-conflict", func(t *testing.T) {
		if err := vpnOutCheckDuplicateIP([]netip.Addr{netip.MustParseAddr("10.20.80.24")}, "wg-other", otherOutbounds); err != nil {
			t.Fatalf("self-edit rejected: %v", err)
		}
		if err := vpnOutCheckDuplicateIP([]netip.Addr{netip.MustParseAddr("10.3.0.10")}, "ov-other", otherOutbounds); err != nil {
			t.Fatalf("self-edit rejected: %v", err)
		}
	})

	t.Run("ignores disabled outbounds and allows free IP in shared subnet", func(t *testing.T) {
		if err := vpnOutCheckDuplicateIP([]netip.Addr{netip.MustParseAddr("10.55.55.55")}, "new-wg", otherOutbounds); err != nil {
			t.Fatalf("disabled outbound blocked new IP: %v", err)
		}
		if err := vpnOutCheckDuplicateIP([]netip.Addr{netip.MustParseAddr("10.3.0.50")}, "new-ov", otherOutbounds); err != nil {
			t.Fatalf("unused IP 10.3.0.50 rejected unexpectedly: %v", err)
		}
	})
}
