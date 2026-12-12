package main

import "testing"

func TestOvpnPickFreeCandidate(t *testing.T) {
	t.Run("skips_host_local_collision_for_clean_slot", func(t *testing.T) {
		candidates := []string{"10.3.0.10", "10.3.0.11"}
		inUse := map[string]bool{}
		hostLocal := map[string]bool{"10.3.0.10": true}
		ip, collided := ovpnPickFreeCandidate(candidates, inUse, hostLocal)
		if ip != "10.3.0.11" || collided {
			t.Fatalf("got (%q, %v), want (10.3.0.11, false)", ip, collided)
		}
	})

	t.Run("falls_back_with_warning_flag_when_only_free_slot_collides", func(t *testing.T) {
		candidates := []string{"10.3.0.10"}
		inUse := map[string]bool{}
		hostLocal := map[string]bool{"10.3.0.10": true}
		ip, collided := ovpnPickFreeCandidate(candidates, inUse, hostLocal)
		if ip != "10.3.0.10" || !collided {
			t.Fatalf("got (%q, %v), want (10.3.0.10, true)", ip, collided)
		}
	})

	t.Run("respects_in_use_leases", func(t *testing.T) {
		candidates := []string{"10.3.0.10", "10.3.0.11"}
		inUse := map[string]bool{"10.3.0.10": true, "10.3.0.11": true}
		hostLocal := map[string]bool{}
		ip, collided := ovpnPickFreeCandidate(candidates, inUse, hostLocal)
		if ip != "" || collided {
			t.Fatalf("got (%q, %v), want (\"\", false)", ip, collided)
		}
	})
}
