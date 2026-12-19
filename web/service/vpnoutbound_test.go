package service

import (
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Masking and keep-on-blank are one mechanism, not two, and the pair is what makes an
// outbound editable without its secrets ever reaching the browser. Tested together
// because each is harmless-looking alone and wrong in a different direction: mask
// without merge and no tunnel can be edited, merge without mask and every private key
// is served to the panel.

// fakeVpnOutDriver is a driver in name only. The framework never inspects settings, so
// a stub is enough to exercise everything around it.
type fakeVpnOutDriver struct {
	secrets []string
}

func (f *fakeVpnOutDriver) Up(VpnOutboundConfig) (string, error)    { return "fake0", nil }
func (f *fakeVpnOutDriver) Down(VpnOutboundConfig) error            { return nil }
func (f *fakeVpnOutDriver) Status(VpnOutboundConfig) (bool, string) { return true, "" }
func (f *fakeVpnOutDriver) Validate(VpnOutboundConfig) error        { return nil }
func (f *fakeVpnOutDriver) SecretKeys() []string                    { return f.secrets }

func init() {
	// Registered from init so it is present however the tests are ordered, and under
	// names no real protocol uses.
	RegisterVpnOutDriver("testsecret", &fakeVpnOutDriver{secrets: []string{"privateKey", "password"}})
	RegisterVpnOutDriver("testplain", &fakeVpnOutDriver{})
}

func TestMaskVpnOutSecretsRemovesDeclaredKeys(t *testing.T) {
	in := json.RawMessage(`{"endpoint":"1.2.3.4:51820","privateKey":"SECRET","password":"hunter2","mtu":1420}`)
	got := maskVpnOutSecrets("testsecret", in)

	var obj map[string]any
	if err := json.Unmarshal(got, &obj); err != nil {
		t.Fatalf("masked output is not JSON: %v", err)
	}
	for _, gone := range []string{"privateKey", "password"} {
		if _, present := obj[gone]; present {
			t.Errorf("%q survived masking", gone)
		}
	}
	// Removed, NOT blanked. A blanked key is present-and-empty, and the merge below
	// treats present as authoritative, so the first save would wipe the stored secret.
	if strings.Contains(string(got), `"privateKey"`) {
		t.Error("privateKey was blanked rather than removed")
	}
	for _, kept := range []string{"endpoint", "mtu"} {
		if _, present := obj[kept]; !present {
			t.Errorf("%q was masked but is not a secret", kept)
		}
	}
}

// A driver that declares nothing must not have its settings touched, and one whose
// blob will not parse must not be shipped verbatim on the theory that it is probably
// fine.
func TestMaskVpnOutSecretsEdgeCases(t *testing.T) {
	plain := json.RawMessage(`{"a":1,"privateKey":"not-declared-secret"}`)
	if got := string(maskVpnOutSecrets("testplain", plain)); got != string(plain) {
		t.Errorf("a driver declaring no secrets had its settings rewritten: %s", got)
	}
	if got := maskVpnOutSecrets("testsecret", json.RawMessage(`not json at all`)); got != nil {
		t.Errorf("an unparseable blob was passed through as %s, want it dropped", got)
	}
	if got := maskVpnOutSecrets("nosuchkind", json.RawMessage(`{"privateKey":"x"}`)); got != nil {
		t.Errorf("settings for an unknown kind were passed through as %s, want them dropped", got)
	}
}

func TestMergeKeptSettings(t *testing.T) {
	stored := json.RawMessage(`{"endpoint":"1.2.3.4:51820","privateKey":"SECRET","mtu":1420}`)

	t.Run("an absent key keeps the stored value", func(t *testing.T) {
		// Exactly what the panel posts after a masked list: no privateKey at all.
		incoming := json.RawMessage(`{"endpoint":"5.6.7.8:51820","mtu":1380}`)
		var got map[string]any
		if err := json.Unmarshal(mergeKeptSettings(incoming, stored), &got); err != nil {
			t.Fatal(err)
		}
		if got["privateKey"] != "SECRET" {
			t.Errorf("privateKey = %v, want the stored SECRET to survive the edit", got["privateKey"])
		}
		if got["endpoint"] != "5.6.7.8:51820" {
			t.Errorf("endpoint = %v, want the edit to win", got["endpoint"])
		}
	})

	t.Run("an explicitly empty value wins, so a secret can be cleared", func(t *testing.T) {
		incoming := json.RawMessage(`{"privateKey":""}`)
		var got map[string]any
		if err := json.Unmarshal(mergeKeptSettings(incoming, stored), &got); err != nil {
			t.Fatal(err)
		}
		if got["privateKey"] != "" {
			t.Errorf("privateKey = %v, want the explicit empty to clear it", got["privateKey"])
		}
	})

	t.Run("nothing stored means the incoming stands", func(t *testing.T) {
		incoming := json.RawMessage(`{"a":1}`)
		if got := string(mergeKeptSettings(incoming, nil)); got != string(incoming) {
			t.Errorf("got %s, want %s", got, incoming)
		}
	})

	t.Run("nothing incoming keeps the whole stored blob", func(t *testing.T) {
		if got := string(mergeKeptSettings(nil, stored)); got != string(stored) {
			t.Errorf("got %s, want the stored blob", got)
		}
	})

	t.Run("a non-object on either side is not merged", func(t *testing.T) {
		incoming := json.RawMessage(`"a bare string"`)
		if got := string(mergeKeptSettings(incoming, stored)); got != string(incoming) {
			t.Errorf("got %s, want the incoming value to stand", got)
		}
	})
}

// The pair has to compose: what List hands the panel, posted back unchanged, must
// reconstruct the original. This is the actual round trip an edit performs, and it is
// the property that would break if masking ever blanked instead of removed.
func TestMaskThenMergeRoundTrip(t *testing.T) {
	stored := json.RawMessage(`{"endpoint":"1.2.3.4:51820","privateKey":"SECRET","password":"hunter2","mtu":1420}`)

	masked := maskVpnOutSecrets("testsecret", stored)
	if strings.Contains(string(masked), "SECRET") || strings.Contains(string(masked), "hunter2") {
		t.Fatalf("a secret reached the panel: %s", masked)
	}

	// The panel edits one visible field and posts back exactly what it was given.
	var obj map[string]any
	if err := json.Unmarshal(masked, &obj); err != nil {
		t.Fatal(err)
	}
	obj["mtu"] = 1380
	edited, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}

	var got map[string]any
	if err := json.Unmarshal(mergeKeptSettings(edited, stored), &got); err != nil {
		t.Fatal(err)
	}
	if got["privateKey"] != "SECRET" || got["password"] != "hunter2" {
		t.Errorf("secrets did not survive the round trip: %v", got)
	}
	if got["mtu"] != float64(1380) {
		t.Errorf("mtu = %v, want the edit to have taken", got["mtu"])
	}
}

func mustTestCIDR(t *testing.T, s string) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatalf("ParseCIDR(%q): %v", s, err)
	}
	return n
}

func TestVpnOutIsStaleMainKernelRoute(t *testing.T) {
	const devIdx = 1512
	tests := []struct {
		name string
		r    netlink.Route
		want bool
	}{
		{
			name: "ipv4 connected subnet in main on tunnel device",
			r: netlink.Route{
				Table:     unix.RT_TABLE_MAIN,
				LinkIndex: devIdx,
				Protocol:  unix.RTPROT_KERNEL,
				Dst:       mustTestCIDR(t, "10.3.0.0/24"),
			},
			want: true,
		},
		{
			name: "ipv4 peer /32 kernel route in main on tunnel device",
			r: netlink.Route{
				Table:     unix.RT_TABLE_MAIN,
				LinkIndex: devIdx,
				Protocol:  unix.RTPROT_KERNEL,
				Dst:       mustTestCIDR(t, "10.0.2.6/32"),
			},
			want: true,
		},
		{
			name: "ipv6 ULA subnet in main on tunnel device",
			r: netlink.Route{
				Table:     unix.RT_TABLE_MAIN,
				LinkIndex: devIdx,
				Protocol:  unix.RTPROT_KERNEL,
				Dst:       mustTestCIDR(t, "fd00:1::/64"),
			},
			want: true,
		},
		{
			name: "ipv6 link-local preserved",
			r: netlink.Route{
				Table:     unix.RT_TABLE_MAIN,
				LinkIndex: devIdx,
				Protocol:  unix.RTPROT_KERNEL,
				Dst:       mustTestCIDR(t, "fe80::/64"),
			},
			want: false,
		},
		{
			name: "multicast route preserved",
			r: netlink.Route{
				Table:     unix.RT_TABLE_MAIN,
				LinkIndex: devIdx,
				Protocol:  unix.RTPROT_KERNEL,
				Dst:       mustTestCIDR(t, "ff00::/8"),
			},
			want: false,
		},
		{
			name: "static operator route preserved",
			r: netlink.Route{
				Table:     unix.RT_TABLE_MAIN,
				LinkIndex: devIdx,
				Protocol:  unix.RTPROT_STATIC,
				Dst:       mustTestCIDR(t, "10.3.0.0/24"),
			},
			want: false,
		},
		{
			name: "another interface's route (e.g. inbound tun-ovpn-4-t) preserved",
			r: netlink.Route{
				Table:     unix.RT_TABLE_MAIN,
				LinkIndex: 1564,
				Protocol:  unix.RTPROT_KERNEL,
				Dst:       mustTestCIDR(t, "10.3.0.0/24"),
			},
			want: false,
		},
		{
			name: "private table route preserved",
			r: netlink.Route{
				Table:     vpnOutRouteTableBase + devIdx,
				LinkIndex: devIdx,
				Protocol:  unix.RTPROT_KERNEL,
				Dst:       mustTestCIDR(t, "10.3.0.0/24"),
			},
			want: false,
		},
		{
			name: "nil dst ignored",
			r: netlink.Route{
				Table:     unix.RT_TABLE_MAIN,
				LinkIndex: devIdx,
				Protocol:  unix.RTPROT_KERNEL,
			},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := vpnOutIsStaleMainKernelRoute(tc.r, devIdx); got != tc.want {
				t.Errorf("vpnOutIsStaleMainKernelRoute(%+v) = %v, want %v", tc.r, got, tc.want)
			}
		})
	}
}

func TestVpnOutStripMainKernelRoutes(t *testing.T) {
	const devIdx = 1512
	origList := vpnOutListMainRoutes
	origDel := vpnOutDelRoute
	t.Cleanup(func() {
		vpnOutListMainRoutes = origList
		vpnOutDelRoute = origDel
	})

	routes := []netlink.Route{
		{Table: unix.RT_TABLE_MAIN, LinkIndex: devIdx, Protocol: unix.RTPROT_KERNEL, Dst: mustTestCIDR(t, "10.3.0.0/24")},
		{Table: unix.RT_TABLE_MAIN, LinkIndex: devIdx, Protocol: unix.RTPROT_STATIC, Dst: mustTestCIDR(t, "172.16.0.0/24")},
		{Table: unix.RT_TABLE_MAIN, LinkIndex: devIdx, Protocol: unix.RTPROT_KERNEL, Dst: mustTestCIDR(t, "fe80::/64")},
		{Table: unix.RT_TABLE_MAIN, LinkIndex: 1564, Protocol: unix.RTPROT_KERNEL, Dst: mustTestCIDR(t, "10.3.0.0/24")},
		{Table: unix.RT_TABLE_MAIN, LinkIndex: devIdx, Protocol: unix.RTPROT_KERNEL, Dst: mustTestCIDR(t, "10.8.0.0/24")},
	}
	vpnOutListMainRoutes = func(linkIndex int) ([]netlink.Route, error) {
		if linkIndex != devIdx {
			t.Fatalf("linkIndex = %d, want %d", linkIndex, devIdx)
		}
		return routes, nil
	}

	var deleted []string
	vpnOutDelRoute = func(r *netlink.Route) error {
		deleted = append(deleted, r.Dst.String())
		if r.Dst.String() == "10.8.0.0/24" {
			return errors.New("simulated EPERM")
		}
		return nil
	}

	got := vpnOutStripMainKernelRoutes(devIdx, "ovpnc-ov")
	if got != 1 {
		t.Errorf("stripped = %d, want 1 (second delete failed)", got)
	}
	if len(deleted) != 2 || deleted[0] != "10.3.0.0/24" || deleted[1] != "10.8.0.0/24" {
		t.Errorf("deleted = %v, want [10.3.0.0/24 10.8.0.0/24]", deleted)
	}
}

func TestReconcileVpnOutEgress(t *testing.T) {
	origListRules := vpnOutListRules
	origUpIdx := vpnOutUpLinkIndex
	origListMain := vpnOutListMainRoutes
	origDelRoute := vpnOutDelRoute
	origHasDef := vpnOutTableHasDeviceDefault
	origRebind := vpnOutRebindEgress
	origVia := vpnOutReconcileViaAndIcmp
	t.Cleanup(func() {
		vpnOutListRules = origListRules
		vpnOutUpLinkIndex = origUpIdx
		vpnOutListMainRoutes = origListMain
		vpnOutDelRoute = origDelRoute
		vpnOutTableHasDeviceDefault = origHasDef
		vpnOutRebindEgress = origRebind
		vpnOutReconcileViaAndIcmp = origVia
	})

	tunnels := []VpnOutboundConfig{
		{Tag: "ov", Kind: VpnOutOpenVPN, Enable: true, Iface: "ovpnc-ov"},
		{Tag: "off", Kind: VpnOutOpenVPN, Enable: false, Iface: "ovpnc-off"},
		{Tag: "down", Kind: VpnOutOpenVPN, Enable: true, Iface: "ovpnc-down"},
	}

	const ovIdx = 1512
	ovTable := vpnOutRouteTableBase + ovIdx

	t.Run("strips re-injected kernel route on reconnect without rebinding healthy table", func(t *testing.T) {
		vpnOutUpLinkIndex = func(iface string) (int, bool) {
			if iface == "ovpnc-ov" {
				return ovIdx, true
			}
			return 0, false
		}
		vpnOutListRules = func() ([]vpnOutRule, []netlink.Rule, error) {
			return []vpnOutRule{{Priority: ovTable, OifName: "ovpnc-ov", Table: ovTable}}, nil, nil
		}
		vpnOutTableHasDeviceDefault = func(table, linkIndex int) bool {
			return table == ovTable && linkIndex == ovIdx
		}
		vpnOutListMainRoutes = func(linkIndex int) ([]netlink.Route, error) {
			return []netlink.Route{
				{Table: unix.RT_TABLE_MAIN, LinkIndex: linkIndex, Protocol: unix.RTPROT_KERNEL, Dst: mustTestCIDR(t, "10.3.0.0/24")},
			}, nil
		}
		var deleted []string
		vpnOutDelRoute = func(r *netlink.Route) error {
			deleted = append(deleted, r.Dst.String())
			return nil
		}
		rebound := 0
		vpnOutRebindEgress = func(string) error {
			rebound++
			return nil
		}
		viaSyncs := 0
		vpnOutReconcileViaAndIcmp = func([]VpnOutboundConfig) { viaSyncs++ }

		reconcileVpnOutEgress(tunnels)

		if len(deleted) != 1 || deleted[0] != "10.3.0.0/24" {
			t.Errorf("deleted = %v, want [10.3.0.0/24]", deleted)
		}
		if rebound != 0 || viaSyncs != 0 {
			t.Errorf("rebound=%d viaSyncs=%d, want 0/0 when table and rule already match", rebound, viaSyncs)
		}
	})

	t.Run("rebinds and updates via/icmp when ifindex changed after restart", func(t *testing.T) {
		const newIdx = 1605
		vpnOutUpLinkIndex = func(iface string) (int, bool) {
			if iface == "ovpnc-ov" {
				return newIdx, true
			}
			return 0, false
		}
		vpnOutListRules = func() ([]vpnOutRule, []netlink.Rule, error) {
			// Only the old table rule exists; newIdx rule is missing.
			return []vpnOutRule{{Priority: ovTable, OifName: "ovpnc-ov", Table: ovTable}}, nil, nil
		}
		vpnOutTableHasDeviceDefault = func(int, int) bool { return false }
		vpnOutListMainRoutes = func(int) ([]netlink.Route, error) { return nil, nil }
		vpnOutDelRoute = func(*netlink.Route) error { return nil }

		var rebound []string
		vpnOutRebindEgress = func(iface string) error {
			rebound = append(rebound, iface)
			return nil
		}
		viaSyncs := 0
		vpnOutReconcileViaAndIcmp = func([]VpnOutboundConfig) { viaSyncs++ }

		reconcileVpnOutEgress(tunnels)

		if len(rebound) != 1 || rebound[0] != "ovpnc-ov" {
			t.Errorf("rebound = %v, want [ovpnc-ov]", rebound)
		}
		if viaSyncs != 1 {
			t.Errorf("viaSyncs = %d, want 1", viaSyncs)
		}
	})

	t.Run("public ReconcileEgress no-ops cleanly without a database handle", func(t *testing.T) {
		(&VpnOutboundService{}).ReconcileEgress()
	})
}
