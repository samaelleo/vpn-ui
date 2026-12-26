package service

import (
	"encoding/json"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// isTemplateItemEnabled reports whether a routing rule or outbound JSON object
// is enabled. Entries without an explicit "enabled" field default to true for
// full backwards compatibility with existing templates.
func isTemplateItemEnabled(item map[string]any) bool {
	if item == nil {
		return true
	}
	if enabled, ok := item["enabled"].(bool); ok {
		return enabled
	}
	return true
}

// collectDisabledOutboundTags scans the raw template outbounds and returns the
// set of tags explicitly marked with "enabled": false. Called before SSH/VPN
// outbound synthesis so disabled managed tunnels are also respected.
func collectDisabledOutboundTags(xrayConfig *xray.Config) map[string]bool {
	disabled := make(map[string]bool)
	if xrayConfig == nil || len(xrayConfig.OutboundConfigs) == 0 {
		return disabled
	}
	var outbounds []map[string]any
	if err := json.Unmarshal(xrayConfig.OutboundConfigs, &outbounds); err != nil {
		return disabled
	}
	for _, ob := range outbounds {
		if !isTemplateItemEnabled(ob) {
			if tag, _ := ob["tag"].(string); tag != "" {
				disabled[tag] = true
			}
		}
	}
	return disabled
}

func isIcmpOnlyRoutingRule(rule map[string]any) bool {
	if rule == nil {
		return false
	}
	netStr, ok := rule["network"].(string)
	if !ok {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(netStr), "icmp")
}

func isApiRoutingRule(rule map[string]any) bool {
	if rule == nil {
		return false
	}
	if tag, _ := rule["outboundTag"].(string); tag == "api" {
		return true
	}
	if inboundTags, ok := rule["inboundTag"].([]any); ok {
		for _, v := range inboundTags {
			if s, _ := v.(string); s == "api" {
				return true
			}
		}
	}
	return false
}

func outboundDialerProxyTag(ob map[string]any) string {
	ss, ok := ob["streamSettings"].(map[string]any)
	if !ok {
		return ""
	}
	sockopt, ok := ss["sockopt"].(map[string]any)
	if !ok {
		return ""
	}
	tag, _ := sockopt["dialerProxy"].(string)
	return strings.TrimSpace(tag)
}

// filterDisabledXrayConfig strips disabled outbounds and routing rules from a
// live xray.Config and removes the panel-only "enabled" metadata key from all
// remaining entries so Xray-core receives pure standard JSON.
//
// Safety guarantees:
//   - Outbounds whose dialerProxy references a disabled outbound are also
//     omitted so Xray does not fail on a dangling dialerProxy tag.
//   - Routing rules targeting a disabled outboundTag are omitted from the live
//     config so disabling an outbound never breaks Xray startup.
//   - Balancer fallbackTag pointing to a disabled outbound is cleared.
//   - The internal "api" routing rule is never dropped.
//   - If all outbounds were disabled, a fallback blackhole outbound is kept so
//     Xray still starts cleanly.
func filterDisabledXrayConfig(xrayConfig *xray.Config, preDisabledTags map[string]bool) {
	if xrayConfig == nil {
		return
	}

	disabledTags := make(map[string]bool, len(preDisabledTags))
	for tag, v := range preDisabledTags {
		if v && tag != "" {
			disabledTags[tag] = true
		}
	}

	// 1. Filter outbounds and strip "enabled" metadata.
	if len(xrayConfig.OutboundConfigs) > 0 {
		var outbounds []map[string]any
		if err := json.Unmarshal(xrayConfig.OutboundConfigs, &outbounds); err == nil {
			for _, ob := range outbounds {
				if !isTemplateItemEnabled(ob) {
					if tag, _ := ob["tag"].(string); tag != "" {
						disabledTags[tag] = true
					}
				}
			}

			// Propagate disabled state along dialerProxy chains so no enabled
			// outbound points at a removed dialerProxy tag.
			for changed := true; changed; {
				changed = false
				for _, ob := range outbounds {
					tag, _ := ob["tag"].(string)
					if tag == "" || disabledTags[tag] {
						continue
					}
					if dp := outboundDialerProxyTag(ob); dp != "" && disabledTags[dp] {
						logger.Warningf("xray config: skipping outbound %q because its dialerProxy %q is disabled", tag, dp)
						disabledTags[tag] = true
						changed = true
					}
				}
			}

			filteredOutbounds := make([]map[string]any, 0, len(outbounds))
			for _, ob := range outbounds {
				tag, _ := ob["tag"].(string)
				if !isTemplateItemEnabled(ob) || (tag != "" && disabledTags[tag]) {
					continue
				}
				delete(ob, "enabled")
				filteredOutbounds = append(filteredOutbounds, ob)
			}

			if len(filteredOutbounds) == 0 {
				filteredOutbounds = append(filteredOutbounds, map[string]any{
					"protocol": "blackhole",
					"tag":      "blocked",
				})
			}

			if b, err := json.Marshal(filteredOutbounds); err == nil {
				xrayConfig.OutboundConfigs = json_util.RawMessage(b)
			}
		}
	}

	// 2. Filter routing rules & sanitize balancers.
	if len(xrayConfig.RouterConfig) > 0 {
		var router map[string]any
		if err := json.Unmarshal(xrayConfig.RouterConfig, &router); err == nil {
			modified := false

			if rawRules, ok := router["rules"].([]any); ok {
				filteredRules := make([]any, 0, len(rawRules))
				for _, item := range rawRules {
					rule, ok := item.(map[string]any)
					if !ok {
						filteredRules = append(filteredRules, item)
						continue
					}
					if !isApiRoutingRule(rule) {
						if !isTemplateItemEnabled(rule) || isIcmpOnlyRoutingRule(rule) {
							modified = true
							continue
						}
						if obTag, _ := rule["outboundTag"].(string); obTag != "" && disabledTags[obTag] {
							modified = true
							continue
						}
					}
					if _, hasEnabled := rule["enabled"]; hasEnabled {
						delete(rule, "enabled")
						modified = true
					}
					if _, hasRemark := rule["remark"]; hasRemark {
						delete(rule, "remark")
						modified = true
					}
					filteredRules = append(filteredRules, rule)
				}
				router["rules"] = filteredRules
			}

			if rawBalancers, ok := router["balancers"].([]any); ok && len(disabledTags) > 0 {
				for _, item := range rawBalancers {
					bal, ok := item.(map[string]any)
					if !ok {
						continue
					}
					if fb, _ := bal["fallbackTag"].(string); fb != "" && disabledTags[fb] {
						delete(bal, "fallbackTag")
						modified = true
					}
				}
			}

			if modified {
				if b, err := json.Marshal(router); err == nil {
					xrayConfig.RouterConfig = json_util.RawMessage(b)
				}
			}
		}
	}
}

// templateOutboundEnabledStates reads each outbound tag's effective enabled
// state from a raw Xray template JSON (omitted "enabled" defaults to true).
func templateOutboundEnabledStates(templateJSON string) map[string]bool {
	states := make(map[string]bool)
	unwrapped := UnwrapXrayTemplateConfig(templateJSON)
	if strings.TrimSpace(unwrapped) == "" {
		return states
	}
	var tpl struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(unwrapped), &tpl); err != nil {
		return states
	}
	for _, ob := range tpl.Outbounds {
		tag, _ := ob["tag"].(string)
		if tag == "" {
			continue
		}
		states[tag] = isTemplateItemEnabled(ob)
	}
	return states
}

// SyncDisabledVpnOutbounds brings host-OS VPN outbound interfaces (wgo*,
// ovpnc-*, etc.) down when their row in the Xray Outbounds table is toggled
// off, and back up when toggled back on. Called when the Xray template is saved.
func SyncDisabledVpnOutbounds(templateJSON string) {
	states := templateOutboundEnabledStates(templateJSON)
	if len(states) == 0 {
		return
	}
	vpnSvc := &VpnOutboundService{}
	for _, cfg := range vpnSvc.List() {
		wantEnabled, present := states[cfg.Tag]
		if !present || wantEnabled == cfg.Enable {
			continue
		}
		if err := vpnSvc.SetEnabled(cfg.Tag, wantEnabled); err != nil {
			logger.Warningf("vpn outbound: failed to set %q enabled=%v from Xray template: %v", cfg.Tag, wantEnabled, err)
		} else {
			logger.Infof("vpn outbound: set %q enabled=%v to match Outbounds toggle", cfg.Tag, wantEnabled)
		}
	}
}
