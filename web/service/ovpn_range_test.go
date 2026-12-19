package service

import (
	"testing"
)

func TestNormalizeOvpnRangesWithHost_AvoidsExternalSubnetsOnAutoAlloc(t *testing.T) {
	used := map[string]bool{}
	hostUsed := map[string]bool{
		"10.2.0": true, // e.g. ovpnc-nl-ovpn
		"10.3.1": true, // e.g. ovpnc-hz-ovpn on TCP mirror 10.3.1
	}

	got, err := normalizeOvpnRangesWithHost(0, 10, 1, used, hostUsed, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 || got[0] != "10.2.2.2-10.2.2.254" {
		t.Fatalf("got %v, want [10.2.2.2-10.2.2.254]", got)
	}
}

func TestNormalizeOvpnRangesWithHost_UserEditableRangeAndValidation(t *testing.T) {
	t.Run("accepts canonical range", func(t *testing.T) {
		got, err := normalizeOvpnRangesWithHost(4, 10, 1, map[string]bool{}, map[string]bool{"10.2.0": true}, []string{"10.2.10.2-10.2.10.254"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(got) != 1 || got[0] != "10.2.10.2-10.2.10.254" {
			t.Fatalf("got %v, want [10.2.10.2-10.2.10.254]", got)
		}
	})

	t.Run("accepts CIDR shorthand", func(t *testing.T) {
		got, err := normalizeOvpnRangesWithHost(4, 10, 1, map[string]bool{}, nil, []string{"10.2.15.0/24"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(got) != 1 || got[0] != "10.2.15.2-10.2.15.254" {
			t.Fatalf("got %v, want [10.2.15.2-10.2.15.254]", got)
		}
	})

	t.Run("rejects out-of-block prefix", func(t *testing.T) {
		if _, err := normalizeOvpnRangesWithHost(4, 10, 1, map[string]bool{}, nil, []string{"192.168.1.2-192.168.1.254"}); err == nil {
			t.Fatal("expected error for non-10.2.x range, got nil")
		}
	})

	t.Run("rejects overlap with another inbound", func(t *testing.T) {
		used := map[string]bool{"10.2.10": true}
		if _, err := normalizeOvpnRangesWithHost(4, 10, 1, used, nil, []string{"10.2.10.2-10.2.10.254"}); err == nil {
			t.Fatal("expected overlap error, got nil")
		}
	})

	t.Run("preserves existing owned block even if hostUsed later overlaps", func(t *testing.T) {
		got, err := normalizeOvpnRangesWithHost(4, 10, 1, map[string]bool{}, map[string]bool{"10.2.0": true}, []string{"10.2.0.2-10.2.0.254"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(got) != 1 || got[0] != "10.2.0.2-10.2.0.254" {
			t.Fatalf("got %v, want existing block preserved", got)
		}
	})
}

func TestNormalizeEditableBlockRangesWithHost_WireGuardAndAwg(t *testing.T) {
	t.Run("WireGuard auto-alloc avoids host wgo subnet", func(t *testing.T) {
		got, err := normalizeEditableBlockRangesWithHost("WireGuard", 0, 5, 1, 7, -1, map[string]bool{}, map[string]bool{"10.7.0": true}, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(got) != 1 || got[0] != "10.7.1.2-10.7.1.254" {
			t.Fatalf("got %v, want [10.7.1.2-10.7.1.254]", got)
		}
	})

	t.Run("WireGuard accepts custom CIDR in 10.7.x and rejects 10.8.x", func(t *testing.T) {
		got, err := normalizeEditableBlockRangesWithHost("WireGuard", 2, 5, 1, 7, -1, map[string]bool{}, nil, []string{"10.7.25.0/24"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(got) != 1 || got[0] != "10.7.25.2-10.7.25.254" {
			t.Fatalf("got %v, want [10.7.25.2-10.7.25.254]", got)
		}
		if _, err := normalizeEditableBlockRangesWithHost("WireGuard", 2, 5, 1, 7, -1, map[string]bool{}, nil, []string{"10.8.25.0/24"}); err == nil {
			t.Fatal("expected error for 10.8.x range on WireGuard")
		}
	})

	t.Run("AmneziaWG accepts custom range in 10.8.x", func(t *testing.T) {
		got, err := normalizeEditableBlockRangesWithHost("AmneziaWG", 3, 5, 1, 8, -1, map[string]bool{}, nil, []string{"10.8.12.2-10.8.12.254"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(got) != 1 || got[0] != "10.8.12.2-10.8.12.254" {
			t.Fatalf("got %v, want [10.8.12.2-10.8.12.254]", got)
		}
	})
}
