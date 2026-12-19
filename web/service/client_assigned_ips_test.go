package service

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestClientAssignedIPsWithMap(t *testing.T) {
	inbounds := []*model.Inbound{
		{
			Id:       1,
			Remark:   "VLESS Main",
			Protocol: model.VLESS,
			Port:     443,
			Enable:   true,
			Settings: `{"clients":[{"email":"samael","id":"u-1","enable":true}]}`,
		},
		{
			Id:       4,
			Remark:   "OVPN",
			Protocol: model.OPENVPN,
			Port:     1195,
			Enable:   true,
			Settings: `{"ipRanges":["10.2.10.2-10.2.10.254"],"clients":[{"email":"samael","id":"samael","password":"p","enable":true,"slot":0}]}`,
		},
		{
			Id:       7,
			Remark:   "WG-EU",
			Protocol: model.WGC,
			Port:     51820,
			Enable:   true,
			Settings: `{"ipRanges":["10.7.0.2-10.7.0.254"],"clients":[{"email":"samael","enable":true,"slot":1},{"email":"other","enable":true,"slot":2}]}`,
		},
	}

	allMap := map[string][]string{
		"samael": {"10.2.10.2", "10.3.10.2", "10.7.0.3/32"},
		"other":  {"10.7.0.4/32"},
	}

	rows := clientAssignedIPsWithMap("SAMAEL", inbounds, allMap)
	if len(rows) != 3 {
		t.Fatalf("got %d rows, want 3: %+v", len(rows), rows)
	}

	// VPN pool inbounds are sorted first by InboundId, then non-pool inbounds.
	if rows[0].InboundId != 4 || !rows[0].HasPool || len(rows[0].Addresses) != 2 {
		t.Fatalf("unexpected OpenVPN row: %+v", rows[0])
	}
	if rows[0].Addresses[0] != "10.2.10.2" || rows[0].Addresses[1] != "10.3.10.2" {
		t.Fatalf("unexpected OpenVPN addresses: %v", rows[0].Addresses)
	}

	if rows[1].InboundId != 7 || !rows[1].HasPool || len(rows[1].Addresses) != 1 || rows[1].Addresses[0] != "10.7.0.3/32" {
		t.Fatalf("unexpected WG row: %+v", rows[1])
	}

	if rows[2].InboundId != 1 || rows[2].HasPool || len(rows[2].Addresses) != 0 {
		t.Fatalf("unexpected VLESS row: %+v", rows[2])
	}
}

func TestListAvailableClientSlots(t *testing.T) {
	wgInbound := &model.Inbound{
		Id:       7,
		Remark:   "WG-EU",
		Protocol: model.WGC,
		Port:     51820,
		Enable:   true,
		Settings: `{"ipRanges":["10.7.2.2-10.7.2.254"],"clients":[{"email":"alice","enable":true,"slot":0},{"email":"bob","enable":true,"slot":2}]}`,
	}

	rep, err := ListAvailableClientSlots(wgInbound, "alice")
	if err != nil {
		t.Fatalf("ListAvailableClientSlots failed: %v", err)
	}
	if rep.CurrentSlot != 0 {
		t.Fatalf("CurrentSlot = %d, want 0", rep.CurrentSlot)
	}
	if rep.Capacity != 253 {
		t.Fatalf("Capacity = %d, want 253", rep.Capacity)
	}
	// Slot 2 is occupied by bob, so options must exclude slot 2 and include slot 0 (current) and slot 1 (free).
	var found0, found1, found2 bool
	for _, opt := range rep.Options {
		switch opt.Slot {
		case 0:
			found0 = true
			if !opt.Current || len(opt.Addresses) != 1 || opt.Addresses[0] != "10.7.2.2/32" {
				t.Errorf("unexpected slot 0 option: %+v", opt)
			}
		case 1:
			found1 = true
			if opt.Current || len(opt.Addresses) != 1 || opt.Addresses[0] != "10.7.2.3/32" {
				t.Errorf("unexpected slot 1 option: %+v", opt)
			}
		case 2:
			found2 = true
		}
	}
	if !found0 || !found1 || found2 {
		t.Fatalf("slot presence mismatch: found0=%v found1=%v found2=%v", found0, found1, found2)
	}

	ovpnInbound := &model.Inbound{
		Id:       4,
		Remark:   "OVPN",
		Protocol: model.OPENVPN,
		Port:     1195,
		Enable:   true,
		Settings: `{"ipRanges":["10.2.10.2-10.2.10.254"],"clients":[{"email":"alice","id":"alice","password":"p","enable":true,"slot":0}]}`,
	}
	ovpnRep, err := ListAvailableClientSlots(ovpnInbound, "alice")
	if err != nil {
		t.Fatalf("ListAvailableClientSlots(ovpn) failed: %v", err)
	}
	if len(ovpnRep.Options) == 0 || len(ovpnRep.Options[0].Addresses) != 2 || ovpnRep.Options[0].Addresses[0] != "10.2.10.2" || ovpnRep.Options[0].Addresses[1] != "10.3.10.2" {
		t.Fatalf("unexpected OpenVPN slot 0 option: %+v", ovpnRep.Options[0])
	}
}
