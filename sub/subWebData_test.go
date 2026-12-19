package sub

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestIsWebXrayProtocol(t *testing.T) {
	xrayProtos := []model.Protocol{
		model.VMESS, model.VLESS, model.Trojan, model.Shadowsocks,
		model.Hysteria, model.Hysteria2, model.ANYTLS, model.TUIC, model.NAIVE,
	}
	for _, p := range xrayProtos {
		if !isWebXrayProtocol(p) {
			t.Errorf("expected %q to be treated as web Xray/proxy protocol", p)
		}
	}

	nonXrayProtos := []model.Protocol{
		model.OPENVPN, model.L2TP, model.PPTP, model.OPENCONNECT,
		model.SSTP, model.IKEV2, model.WGC, model.AWG, model.GRE,
		model.SSH, model.MTPROTO, model.SMARTDNS,
	}
	for _, p := range nonXrayProtos {
		if isWebXrayProtocol(p) {
			t.Errorf("expected %q NOT to be treated as web Xray/proxy protocol", p)
		}
	}
}

func TestBuildVpnCredentialCards(t *testing.T) {
	client := &model.Client{
		ID:       "samael2",
		Email:    "samael2@example.com",
		Password: "secret-pass",
		Secret:   "0123456789abcdef0123456789abcdef",
	}

	t.Run("L2TP with IPsec PSK", func(t *testing.T) {
		inb := &model.Inbound{
			Protocol: model.L2TP,
			Remark:   "Iran L2TP",
			Port:     1701,
			Settings: `{"ipsecEnable":true,"ipsecPsk":"my-psk-123"}`,
		}
		cards := buildVpnCredentialCards(inb, client, "vpn.example.com", "")
		if len(cards) != 1 {
			t.Fatalf("got %d cards, want 1", len(cards))
		}
		c := cards[0]
		if c.Label != "L2TP / IPsec" || c.Server != "vpn.example.com" || c.Port != 0 {
			t.Fatalf("unexpected card header: %+v", c)
		}
		if c.Username != "samael2" || c.Password != "secret-pass" || c.Psk != "my-psk-123" {
			t.Fatalf("unexpected credentials: %+v", c)
		}
	})

	t.Run("IKEv2 EAP includes Android identifier hint", func(t *testing.T) {
		inb := &model.Inbound{
			Protocol: model.IKEV2,
			Remark:   "EU IKEv2",
			Settings: `{"authMode":"eap-mschapv2"}`,
		}
		cards := buildVpnCredentialCards(inb, client, "62.60.132.130", "")
		if len(cards) != 1 || cards[0].Hint == "" || cards[0].Psk != "" {
			t.Fatalf("unexpected IKEv2 card: %+v", cards)
		}
	})

	t.Run("Cisco OpenConnect with externalProxy and port", func(t *testing.T) {
		inb := &model.Inbound{
			Protocol: model.OPENCONNECT,
			Remark:   "Cisco",
			Port:     4433,
			Settings: `{"externalProxy":[{"dest":"edge.example.com","port":8443,"remark":"Edge"}]}`,
		}
		cards := buildVpnCredentialCards(inb, client, "origin.example.com", "")
		if len(cards) != 1 {
			t.Fatalf("got %d cards, want 1", len(cards))
		}
		c := cards[0]
		if c.Label != "Cisco OpenConnect" || c.Server != "edge.example.com" || c.Port != 8443 || c.Remark != "Cisco (Edge)" {
			t.Fatalf("unexpected OpenConnect card: %+v", c)
		}
	})

	t.Run("MTProto keeps secret and tgUrl only", func(t *testing.T) {
		inb := &model.Inbound{
			Protocol: model.MTPROTO,
			Port:     8443,
			Settings: `{}`,
		}
		tg := "tg://proxy?server=mt.example.com&port=8443&secret=dd0123"
		cards := buildVpnCredentialCards(inb, client, "mt.example.com", tg)
		if len(cards) != 1 {
			t.Fatalf("got %d cards, want 1", len(cards))
		}
		c := cards[0]
		if c.Username != "" || c.Password != "" || c.Secret != client.Secret || c.TgUrl != tg || c.Port != 8443 {
			t.Fatalf("unexpected MTProto card: %+v", c)
		}
	})
}
