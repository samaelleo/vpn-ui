package service

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"

	"gorm.io/gorm"
)

// Read-only introspection of the VPN address plane.
//
// Everything here is already decided by the panel and stored, but until now none of it
// was READABLE over the API. An operator could set `ipRanges` and `userLimit` and never
// find out what they actually got: the pool is auto-assigned by NormalizeVpnRanges, the
// slot is allocated by AddInbound, and the tunnel address an account ends up on is
// computed from the two of them by code the caller cannot run. The answers existed only
// inside a generated daemon config or a rendered client config, and for the PPP family
// (l2tp, pptp, openconnect, sstp, ikev2) not even there.
//
// That gap is not cosmetic. The address is what an operator writes firewall rules
// against, what they hand to a customer for a site-to-site route, and the first thing
// they need when an account is reachable but not routing. Guessing it means
// reimplementing slotOr + effectiveUserLimit + vpnAccountDeviceIPs outside the panel and
// silently drifting from it the first time either changes.
//
// THE ADDRESSES ARE NOT RECOMPUTED HERE. They come from BuildVpnEmailToIPMap, the same
// mapper the Xray config generator uses to turn email-based routing rules into
// source-IP rules, so what this reports is by construction what the data plane routes.
// Every per-protocol special case (the ikev2 psk/eap-tls whole-block lease, the
// wg-c/awg/gre gateway CIDR, OpenVPN's two transports) is inherited rather than
// restated, which is the point: a second implementation would be a second thing to keep
// in step, and this file exists precisely because that kind of drift is invisible.

// VpnAccountAddressing is one account's place in an inbound's address pool.
type VpnAccountAddressing struct {
	Email string `json:"email"`
	// Slot is the account's index into the pool, which is what its address is derived
	// from. Stored on the account; falls back to its position in clients[] for rows
	// written before slots existed (see slotOr).
	Slot int `json:"slot"`
	// Addresses is what the data plane will route for this account ON THIS INBOUND.
	// One entry for a single-device account, K for a device block, one CIDR for the
	// gateway protocols, and two sets for an OpenVPN inbound serving both transports.
	Addresses []string `json:"addresses"`
}

// VpnAddressingReport is everything readable about one inbound's address plane.
type VpnAddressingReport struct {
	InboundId int            `json:"inboundId"`
	Protocol  model.Protocol `json:"protocol"`

	// Ranges is the pool as stored, in the allocator's own "A.B.C.s-A.B.C.e" spelling
	// (NOT CIDR). Subnets is the same thing as the /24 prefixes the allocator works in.
	Ranges  []string `json:"ranges"`
	Subnets []string `json:"subnets"`

	// UserLimit reports the posted value, what it actually resolves to, and why. This
	// is the field most worth reading back: the resolution is not the identity, and
	// three separate rules apply depending on presence and protocol.
	UserLimit VpnUserLimitReport `json:"userLimit"`

	// Accounts is how many accounts the CURRENT pool holds, MaxAccounts an upper bound
	// after the pool has auto-expanded as far as it is allowed to. Both are counts of
	// accounts, not addresses: an account occupies EffectiveK of them.
	Capacity    int `json:"capacity"`
	MaxAccounts int `json:"maxAccounts"`
	Used        int `json:"used"`

	Accounts []VpnAccountAddressing `json:"accounts"`
}

// VpnUserLimitReport spells out the User Limit resolution, which is the single most
// misread number in the settings JSON.
//
// Three rules, and which one applies depends on both presence and protocol:
//
//   - ABSENT is not 0. A missing key means a legacy single-device inbound and resolves
//     to 1; an explicit 0 means "no limit".
//   - "No limit" is NOT 64. For every pool protocol except the gateway ones it resolves
//     to noLimitDevices, a generous bounded block, because the account has to own a real
//     run of consecutive addresses for per-account routing to work at all.
//   - wg-c and awg read an explicit 0 as the MAXIMUM (a full 64-device block), because
//     there the number only sizes the account's gateway block and gates nothing.
//
// A caller who sets 0 expecting 64 and gets a different block is not doing anything
// wrong, they are reading the browser model's comment rather than the server's rule.
// Reporting Posted and Effective side by side is the cheapest way to end that.
type VpnUserLimitReport struct {
	// Posted is the stored value, or nil when the key is absent.
	Posted *int `json:"posted"`
	// Effective is the device-block size actually used for this protocol.
	Effective int `json:"effective"`
	// Rule names which of the three resolutions applied, for a caller that wants to
	// branch rather than parse prose: "absent-legacy", "no-limit", "explicit".
	Rule string `json:"rule"`
}

// VpnPoolBlock is one /24 of the VPN address space and who holds it.
type VpnPoolBlock struct {
	Subnet    string         `json:"subnet"` // "A.B.C", the /24 prefix
	Protocol  model.Protocol `json:"protocol"`
	InboundId int            `json:"inboundId"`
	Remark    string         `json:"remark"`
}

// InboundAddressing builds the address-plane report for one inbound. ok is false for a
// protocol with no address pool at all: the relays (mtproto, ssh) and every Xray-native
// protocol hand out no client address, so there is nothing to report rather than an
// empty pool to misread as one.
func InboundAddressing(inbound *model.Inbound) (*VpnAddressingReport, bool) {
	if inbound == nil || !isVpnProtocol(inbound.Protocol) {
		return nil, false
	}

	ranges := inboundRanges(inbound)
	report := &VpnAddressingReport{
		InboundId: inbound.Id,
		Protocol:  inbound.Protocol,
		Ranges:    ranges,
		Subnets:   subnetsOf(ranges),
		UserLimit: inboundUserLimitReport(inbound),
		Accounts:  []VpnAccountAddressing{},
	}
	report.Capacity = vpnAccountsCapacity(report.Subnets, report.UserLimit.Effective)
	if max, ok := maxVpnAccounts(inbound); ok {
		report.MaxAccounts = max
	}

	clients, err := (&InboundService{}).GetClients(inbound)
	if err != nil {
		// A pool with unreadable accounts is still a pool worth reporting. Returning
		// nothing here would make a single malformed client entry look like "this
		// inbound has no addressing", which is the opposite of the truth.
		return report, true
	}
	report.Used = len(clients)

	// The authoritative map, panel-wide and keyed by email. Filtering it to this
	// inbound's own subnets is what makes it per-inbound, and it is exact rather than
	// approximate: the allocator's central invariant is that no two inbounds share a
	// /24 (see usedVpnSubnets, which is what stops the assignment in the first place),
	// so an address inside this inbound's subnets can only have come from it.
	//
	// An account on SEVERAL inbounds is precisely why this filter has to exist: its
	// entry in the map carries every inbound's addresses merged together, and reporting
	// those here would tell an operator their l2tp account answers on a wg-c address.
	all := BuildVpnEmailToIPMap()
	mine := subnetSet(report.Subnets)
	// OpenVPN owns a second /24 per range: the TCP side mirrors the UDP block into
	// 10.3.x, and those addresses are as much this inbound's as the UDP ones.
	if inbound.Protocol == model.OPENVPN {
		for _, s := range report.Subnets {
			mine[mirrorOvpnSubnet(s)] = true
		}
	}

	for i, client := range clients {
		if client.Email == "" {
			continue
		}
		report.Accounts = append(report.Accounts, VpnAccountAddressing{
			Email:     client.Email,
			Slot:      slotOr(client.Slot, i),
			Addresses: addressesInSubnets(all[client.Email], mine),
		})
	}
	return report, true
}

// inboundUserLimitReport resolves the User Limit the way the inbound's own protocol
// does, and says which rule it used. See VpnUserLimitReport for why the three differ.
func inboundUserLimitReport(inbound *model.Inbound) VpnUserLimitReport {
	var raw struct {
		UserLimit *int `json:"userLimit"`
	}
	_ = json.Unmarshal([]byte(inbound.Settings), &raw)

	out := VpnUserLimitReport{Posted: raw.UserLimit}
	gateway := inbound.Protocol == model.WGC || inbound.Protocol == model.AWG
	switch {
	case raw.UserLimit == nil:
		out.Rule = "absent-legacy"
	case *raw.UserLimit == 0:
		out.Rule = "no-limit"
	default:
		out.Rule = "explicit"
	}
	if gateway {
		out.Effective = wgcEffectiveK(raw.UserLimit)
	} else {
		out.Effective = effectiveUserLimit(raw.UserLimit)
	}
	return out
}

// subnetSet indexes /24 prefixes for membership tests.
func subnetSet(subnets []string) map[string]bool {
	out := make(map[string]bool, len(subnets))
	for _, s := range subnets {
		out[s] = true
	}
	return out
}

// addressesInSubnets keeps the addresses that fall inside the given /24 prefixes.
//
// Entries may be a bare address or a CIDR (the gateway protocols and the ikev2
// whole-block modes report a block, not a host), so the prefix is taken off the address
// half before the /24 is read. Anything unparseable is dropped rather than guessed at:
// reporting an address the data plane does not actually route would be worse than
// reporting one fewer.
func addressesInSubnets(addresses []string, subnets map[string]bool) []string {
	out := []string{}
	for _, addr := range addresses {
		host := addr
		if slash := strings.IndexByte(host, '/'); slash >= 0 {
			host = host[:slash]
		}
		dot := strings.LastIndexByte(host, '.')
		if dot < 0 {
			continue
		}
		if subnets[host[:dot]] {
			out = append(out, addr)
		}
	}
	return out
}

// VpnPoolOccupancy lists every /24 of the VPN address space that an inbound currently
// holds, ordered by subnet.
//
// The pool is assigned by the panel and never surfaced, so an operator planning a range
// by hand has no way to see what is already taken. Posting one that overlaps is refused
// (for the protocols where ranges are editable) with an error that names the conflict
// but not the map, so the only way to find a free block was trial and error.
func VpnPoolOccupancy() []VpnPoolBlock {
	db := database.GetDB()
	if db == nil {
		return []VpnPoolBlock{}
	}
	var inbounds []*model.Inbound
	if err := db.Model(model.Inbound{}).Find(&inbounds).Error; err != nil {
		return []VpnPoolBlock{}
	}

	out := []VpnPoolBlock{}
	for _, inbound := range inbounds {
		if !isVpnProtocol(inbound.Protocol) {
			continue
		}
		subnets := subnetsOf(inboundRanges(inbound))
		if inbound.Protocol == model.OPENVPN {
			// The TCP mirror is held by this inbound too, and an operator who cannot
			// see it will eventually try to allocate over it.
			for _, s := range append([]string{}, subnets...) {
				subnets = append(subnets, mirrorOvpnSubnet(s))
			}
		}
		for _, subnet := range subnets {
			if subnet == "" {
				continue
			}
			out = append(out, VpnPoolBlock{
				Subnet:    subnet,
				Protocol:  inbound.Protocol,
				InboundId: inbound.Id,
				Remark:    inbound.Remark,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Subnet != out[j].Subnet {
			return subnetLess(out[i].Subnet, out[j].Subnet)
		}
		return out[i].InboundId < out[j].InboundId
	})
	return out
}

// subnetLess orders "A.B.C" prefixes numerically. Sorting them as strings puts
// "10.10.x" before "10.2.x", which reads as corruption in a list an operator is
// scanning for a free block.
func subnetLess(a, b string) bool {
	var a1, a2, a3, b1, b2, b3 int
	if _, err := fmt.Sscanf(a, "%d.%d.%d", &a1, &a2, &a3); err != nil {
		return a < b
	}
	if _, err := fmt.Sscanf(b, "%d.%d.%d", &b1, &b2, &b3); err != nil {
		return a < b
	}
	if a1 != b1 {
		return a1 < b1
	}
	if a2 != b2 {
		return a2 < b2
	}
	return a3 < b3
}

// ClientInboundIPRow describes one inbound serving a client and the static
// tunnel IP address(es) assigned to that client on that inbound (if any).
type ClientInboundIPRow struct {
	InboundId int            `json:"inboundId"`
	Remark    string         `json:"remark"`
	Protocol  model.Protocol `json:"protocol"`
	Port      int            `json:"port"`
	Enable    bool           `json:"enable"`
	HasPool   bool           `json:"hasPool"`
	Slot      int            `json:"slot"`
	Ranges    []string       `json:"ranges,omitempty"`
	Addresses []string       `json:"addresses"`
}

// ClientAssignedIPs returns one row per inbound that serves the given client
// email, populated with the exact tunnel addresses from BuildVpnEmailToIPMap.
// Callers must pass only inbounds already filtered for the caller's ownership.
func ClientAssignedIPs(email string, inbounds []*model.Inbound) []ClientInboundIPRow {
	return clientAssignedIPsWithMap(email, inbounds, BuildVpnEmailToIPMap())
}

func clientAssignedIPsWithMap(email string, inbounds []*model.Inbound, all map[string][]string) []ClientInboundIPRow {
	wantKey := accountKey(email)
	if wantKey == "" {
		return []ClientInboundIPRow{}
	}
	inboundSvc := &InboundService{}
	rows := make([]ClientInboundIPRow, 0)
	for _, inbound := range inbounds {
		if inbound == nil {
			continue
		}
		clients, err := inboundSvc.GetClients(inbound)
		if err != nil {
			continue
		}
		for i, client := range clients {
			if accountKey(client.Email) != wantKey {
				continue
			}
			row := ClientInboundIPRow{
				InboundId: inbound.Id,
				Remark:    inbound.Remark,
				Protocol:  inbound.Protocol,
				Port:      inbound.Port,
				Enable:    inbound.Enable,
				Addresses: []string{},
			}
			if isVpnProtocol(inbound.Protocol) {
				ranges := inboundRanges(inbound)
				subnets := subnetsOf(ranges)
				mine := subnetSet(subnets)
				if inbound.Protocol == model.OPENVPN {
					for _, s := range subnets {
						mine[mirrorOvpnSubnet(s)] = true
					}
				}
				addrs := addressesInSubnets(all[client.Email], mine)
				if addrs == nil {
					addrs = []string{}
				}
				row.HasPool = true
				row.Slot = slotOr(client.Slot, i)
				row.Ranges = ranges
				row.Addresses = addrs
			}
			rows = append(rows, row)
			break
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].HasPool != rows[j].HasPool {
			return rows[i].HasPool
		}
		return rows[i].InboundId < rows[j].InboundId
	})
	return rows
}

// AvailableClientIPOption describes one selectable slot and its resulting IP(s)
// inside a VPN inbound's address pool.
type AvailableClientIPOption struct {
	Slot      int      `json:"slot"`
	Addresses []string `json:"addresses"`
	Label     string   `json:"label"`
	Current   bool     `json:"current,omitempty"`
}

// AvailableClientSlotsReport is returned by ListAvailableClientSlots for the
// "Change IP" picker in the Assigned IPs modal.
type AvailableClientSlotsReport struct {
	InboundId   int                       `json:"inboundId"`
	Protocol    model.Protocol            `json:"protocol"`
	Remark      string                    `json:"remark"`
	CurrentSlot int                       `json:"currentSlot"`
	Capacity    int                       `json:"capacity"`
	Options     []AvailableClientIPOption `json:"options"`
}

func slotAddressesForInbound(inbound *model.Inbound, slot int) []string {
	if inbound == nil || slot < 0 || !isVpnProtocol(inbound.Protocol) {
		return nil
	}
	ranges := inboundRanges(inbound)
	subnets := subnetsOf(ranges)
	k := inboundUserLimitReport(inbound).Effective

	switch inbound.Protocol {
	case model.OPENVPN:
		var out []string
		if k <= 1 {
			udpNet, udpPref := ovpnBlock(ranges, "udp", inbound.Id)
			if ip := ovpnBlockClientIP(udpNet, udpPref, slot); ip != "" {
				out = append(out, ip)
			}
			tcpNet, tcpPref := ovpnBlock(ranges, "tcp", inbound.Id)
			if ip := ovpnBlockClientIP(tcpNet, tcpPref, slot); ip != "" {
				out = append(out, ip)
			}
			return out
		}
		out = append(out, vpnAccountDeviceIPs(subnets, slot, k)...)
		tcpSubs := make([]string, len(subnets))
		for i, s := range subnets {
			tcpSubs[i] = mirrorOvpnSubnet(s)
		}
		out = append(out, vpnAccountDeviceIPs(tcpSubs, slot, k)...)
		return out
	case model.WGC, model.AWG, model.GRE:
		if k <= 1 {
			if ip := computeVpnClientIP(ranges, inbound.Id, slot, string(inbound.Protocol)); ip != nil {
				return []string{ip.String() + "/32"}
			}
			return nil
		}
		sub, hostBase, ok := vpnAccountBlock(subnets, slot, k)
		if !ok {
			return nil
		}
		return []string{fmt.Sprintf("%s.%d/%d", sub, hostBase, 32-log2i(k))}
	default:
		if k <= 1 {
			if ip := computeVpnClientIP(ranges, inbound.Id, slot, string(inbound.Protocol)); ip != nil {
				return []string{ip.String()}
			}
			return nil
		}
		return vpnAccountDeviceIPs(subnets, slot, k)
	}
}

func formatSlotOptionLabel(proto model.Protocol, addrs []string) string {
	if len(addrs) == 0 {
		return ""
	}
	if proto == model.OPENVPN && len(addrs) == 2 {
		return fmt.Sprintf("UDP %s  /  TCP %s", addrs[0], addrs[1])
	}
	if len(addrs) <= 3 {
		return strings.Join(addrs, ", ")
	}
	return fmt.Sprintf("%s … %s (%d IPs)", addrs[0], addrs[len(addrs)-1], len(addrs))
}

// ListAvailableClientSlots computes the current slot and every free slot inside
// inbound's pool for the given email. The caller must pass the full (unfiltered)
// inbound so slots occupied by other accounts are never offered as free.
func ListAvailableClientSlots(inbound *model.Inbound, email string) (*AvailableClientSlotsReport, error) {
	if inbound == nil || !isVpnProtocol(inbound.Protocol) {
		return nil, fmt.Errorf("protocol %q has no assignable IP pool", inbound.Protocol)
	}
	wantKey := accountKey(email)
	if wantKey == "" {
		return nil, fmt.Errorf("email is required")
	}

	clients, err := (&InboundService{}).GetClients(inbound)
	if err != nil {
		return nil, err
	}

	occupied := map[int]bool{}
	currentSlot := -1
	for i, c := range clients {
		sl := slotOr(c.Slot, i)
		if accountKey(c.Email) == wantKey {
			currentSlot = sl
		} else {
			occupied[sl] = true
		}
	}
	if currentSlot < 0 {
		return nil, fmt.Errorf("client %q not found on inbound #%d", email, inbound.Id)
	}

	ranges := inboundRanges(inbound)
	subnets := subnetsOf(ranges)
	k := inboundUserLimitReport(inbound).Effective
	capacity := vpnAccountsCapacity(subnets, k)
	if capacity <= currentSlot {
		capacity = currentSlot + 1
	}

	options := make([]AvailableClientIPOption, 0, capacity)
	for slot := 0; slot < capacity; slot++ {
		if occupied[slot] && slot != currentSlot {
			continue
		}
		addrs := slotAddressesForInbound(inbound, slot)
		if len(addrs) == 0 {
			continue
		}
		options = append(options, AvailableClientIPOption{
			Slot:      slot,
			Addresses: addrs,
			Label:     formatSlotOptionLabel(inbound.Protocol, addrs),
			Current:   slot == currentSlot,
		})
	}

	return &AvailableClientSlotsReport{
		InboundId:   inbound.Id,
		Protocol:    inbound.Protocol,
		Remark:      inbound.Remark,
		CurrentSlot: currentSlot,
		Capacity:    capacity,
		Options:     options,
	}, nil
}

// ChangeClientSlot reassigns a client's pool slot (and therefore its static
// tunnel IP(s)) on one VPN inbound, validating bounds and non-collision, and
// keeping both inbound.Settings and account_inbounds in sync.
func ChangeClientSlot(inboundId int, email string, targetSlot int) (model.Protocol, error) {
	wantKey := accountKey(email)
	if wantKey == "" {
		return "", fmt.Errorf("email is required")
	}
	if targetSlot < 0 {
		return "", fmt.Errorf("invalid slot %d", targetSlot)
	}

	var proto model.Protocol
	err := database.GetDB().Transaction(func(tx *gorm.DB) error {
		var inbound model.Inbound
		if err := tx.First(&inbound, inboundId).Error; err != nil {
			return err
		}
		if !isVpnProtocol(inbound.Protocol) {
			return fmt.Errorf("protocol %q has no assignable IP pool", inbound.Protocol)
		}
		proto = inbound.Protocol

		ranges := inboundRanges(&inbound)
		subnets := subnetsOf(ranges)
		k := inboundUserLimitReport(&inbound).Effective
		capacity := vpnAccountsCapacity(subnets, k)
		if targetSlot >= capacity {
			return fmt.Errorf("slot %d is out of range for inbound #%d (capacity %d)", targetSlot, inboundId, capacity)
		}

		var settings map[string]any
		if err := json.Unmarshal([]byte(inbound.Settings), &settings); err != nil {
			return fmt.Errorf("parse inbound settings: %w", err)
		}
		rawClients, ok := settings["clients"].([]any)
		if !ok {
			return fmt.Errorf("inbound #%d has no clients list", inboundId)
		}

		targetIdx := -1
		for i, item := range rawClients {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			cEmail, _ := m["email"].(string)
			var slotPtr *int
			if v, exists := m["slot"]; exists && v != nil {
				if f, ok := v.(float64); ok {
					sv := int(f)
					slotPtr = &sv
				}
			}
			sl := slotOr(slotPtr, i)
			if accountKey(cEmail) == wantKey {
				targetIdx = i
			} else if sl == targetSlot {
				return fmt.Errorf("IP slot %d is already assigned to %q", targetSlot, cEmail)
			}
		}
		if targetIdx < 0 {
			return fmt.Errorf("client %q not found on inbound #%d", email, inboundId)
		}

		targetMap := rawClients[targetIdx].(map[string]any)
		targetMap["slot"] = targetSlot
		rawClients[targetIdx] = targetMap
		settings["clients"] = rawClients

		encoded, err := json.MarshalIndent(settings, "", "  ")
		if err != nil {
			return err
		}
		inbound.Settings = string(encoded)
		if err := tx.Model(&model.Inbound{}).Where("id = ?", inboundId).Update("settings", inbound.Settings).Error; err != nil {
			return err
		}

		// Mirror the new slot into account_inbounds so account projections keep it.
		var acc model.Account
		if err := tx.Where("LOWER(TRIM(email)) = ?", wantKey).First(&acc).Error; err == nil {
			var ai model.AccountInbound
			if err := tx.Where("account_id = ? AND inbound_id = ?", acc.Id, inboundId).First(&ai).Error; err == nil {
				updates := map[string]any{"slot": targetSlot}
				if strings.TrimSpace(ai.Extra) != "" {
					var extraMap map[string]any
					if json.Unmarshal([]byte(ai.Extra), &extraMap) == nil && extraMap != nil {
						extraMap["slot"] = targetSlot
						if b, merr := json.Marshal(extraMap); merr == nil {
							updates["extra"] = string(b)
						}
					}
				}
				if err := tx.Model(&model.AccountInbound{}).
					Where("account_id = ? AND inbound_id = ?", acc.Id, inboundId).
					Updates(updates).Error; err != nil {
					return err
				}
			}
		}
		return nil
	})
	return proto, err
}
