package service

import (
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestWgOutSettingsValidateReverseMode(t *testing.T) {
	serverPriv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peerPriv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}

	base := func() wgOutSettings {
		return wgOutSettings{
			PrivateKey:    serverPriv.String(),
			PeerPublicKey: peerPriv.PublicKey().String(),
			Address:       "10.66.0.1/24",
		}
	}

	t.Run("listen port allows empty endpoint", func(t *testing.T) {
		st := base()
		st.ListenPort = 51825
		if err := st.validate(); err != nil {
			t.Fatalf("expected valid reverse config, got error: %v", err)
		}
	})

	t.Run("no listen port still requires endpoint", func(t *testing.T) {
		st := base()
		if err := st.validate(); err == nil {
			t.Fatal("expected error when both ListenPort and Endpoint are empty")
		}
	})

	t.Run("invalid listen ports rejected", func(t *testing.T) {
		for _, p := range []int{-1, 70000} {
			st := base()
			st.ListenPort = p
			if err := st.validate(); err == nil {
				t.Errorf("expected error for listenPort=%d", p)
			}
		}
	})

	t.Run("listen port with valid endpoint allowed", func(t *testing.T) {
		st := base()
		st.ListenPort = 51825
		st.Endpoint = "1.2.3.4:51820"
		if err := st.validate(); err != nil {
			t.Fatalf("expected valid config, got error: %v", err)
		}
	})

	t.Run("listen port with malformed endpoint rejected", func(t *testing.T) {
		st := base()
		st.ListenPort = 51825
		st.Endpoint = "not-an-endpoint"
		if err := st.validate(); err == nil {
			t.Fatal("expected error for malformed endpoint")
		}
	})
}

func TestWgOutSettingsKeepaliveDefault(t *testing.T) {
	stListen := wgOutSettings{ListenPort: 51825}
	if got := stListen.keepalive(); got != 0 {
		t.Fatalf("listen mode default keepalive = %v, want 0", got)
	}

	stClient := wgOutSettings{}
	if got := stClient.keepalive(); got != vpnOutDefaultKeepalive {
		t.Fatalf("client mode default keepalive = %v, want %v", got, vpnOutDefaultKeepalive)
	}

	custom := 15
	stOverride := wgOutSettings{ListenPort: 51825, Keepalive: &custom}
	if got := stOverride.keepalive(); got != 15*time.Second {
		t.Fatalf("explicit keepalive = %v, want 15s", got)
	}
}

func TestGenerateWireguardReverseKeypair(t *testing.T) {
	res, err := GenerateWireguardReverseKeypair("vpn.example.com")
	if err != nil {
		t.Fatalf("GenerateWireguardReverseKeypair: %v", err)
	}

	sPrivStr, _ := res["serverPrivateKey"].(string)
	sPubStr, _ := res["serverPublicKey"].(string)
	pPrivStr, _ := res["peerPrivateKey"].(string)
	pPubStr, _ := res["peerPublicKey"].(string)
	host, _ := res["host"].(string)
	addr, _ := res["address"].(string)
	port, _ := res["listenPort"].(int)

	sPriv, err := wgtypes.ParseKey(sPrivStr)
	if err != nil {
		t.Fatalf("invalid serverPrivateKey: %v", err)
	}
	if sPriv.PublicKey().String() != sPubStr {
		t.Fatalf("serverPublicKey mismatch: got %s, want %s", sPubStr, sPriv.PublicKey().String())
	}

	pPriv, err := wgtypes.ParseKey(pPrivStr)
	if err != nil {
		t.Fatalf("invalid peerPrivateKey: %v", err)
	}
	if pPriv.PublicKey().String() != pPubStr {
		t.Fatalf("peerPublicKey mismatch: got %s, want %s", pPubStr, pPriv.PublicKey().String())
	}

	if host == "" {
		t.Error("expected non-empty host")
	}
	if addr == "" {
		t.Error("expected non-empty address")
	}
	if port < 1 || port > 65535 {
		t.Errorf("invalid listenPort: %d", port)
	}
}
