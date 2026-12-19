# Changelog

## v1.13.0 — 2026-12-19

### ✨ New: Outbound Health Check (Orphaned Tunnels & IP Conflict Detector)
- **Backend Health Inspector (`web/service/outbound_health.go`, `web/controller/xray_setting.go`, `web/service/outbound_health_test.go`):** Added `GET /panel/xray/health` (`CheckOutboundHealth`) to automatically detect (1) orphaned managed VPN/SSH background tunnels missing from the Xray Outbounds table (including their kernel interface and local IP addresses), and (2) local IP collisions between active VPN outbound interfaces (`wgo*`, `ovpnc-*`, etc.) and active VPN inbound client pools (`wg-c`, `awg`, `openvpn`, etc.).
- **Outbounds UI Alert Banners (`web/html/settings/xray/outbounds.html`, `web/html/xray.html`):** Added automatic warning/error banners above the Outbounds table listing any orphaned tunnels with one-click **Restore** and **Stop & Delete** buttons, plus detailed IP conflict alerts naming the exact colliding IP, outbound tag/interface, inbound remark, and client email.

## v1.12.1 — 2026-12-19

### 🐛 Fixes (VPN Outbounds Toggle)
- **Tear Down / Bring Up Host VPN Outbound Interfaces on Toggle (`web/service/vpnoutbound.go`, `web/service/xray_toggle.go`, `web/controller/xray_setting.go`, `web/service/xray_toggle_test.go`):** Added `VpnOutboundService.SetEnabled` and `SyncDisabledVpnOutbounds` invoked when saving the Xray template, so toggling a VPN outbound (`wgo*`, `ovpnc-*`, etc.) **Off** in the Outbounds table actually brings down its OS tunnel interface, releases its local IP immediately (preventing IP collisions with inbound subnets), and persists `enable: false` across panel restarts. Toggling it back **On** and saving brings the tunnel back up cleanly.

## v1.12.0 — 2026-12-17

### ✨ New: Per-Client IP Reassignment & Editable WireGuard / AmneziaWG IP Ranges
- **Change Client IP API & Modal (`web/service/vpnaddressing.go`, `web/controller/addressing.go`, `web/controller/inbound.go`, `web/html/modals/client_assigned_ips_modal.html`, `web/service/client_assigned_ips_test.go`):** Added `GET /panel/api/inbounds/:id/availableSlots/:email` and `POST /panel/api/inbounds/:id/changeClientIp` (gated by `PermEditClient` and reseller ownership) to let operators pick any free IP/block slot within a VPN inbound's pool, updating both `inbound.Settings` and `account_inbounds` and reconciling the protocol daemon + Xray routing immediately. Added a **Change IP** button with a searchable available-IP selector inside the **Assigned IPs** modal (plus a reminder notice for config-embedded protocols `wg-c`/`awg`/`gre`).
- **Editable WireGuard & AmneziaWG IP Ranges (`web/service/vpnrange.go`, `web/html/form/protocol/wgc.html`, `web/html/form/protocol_legacy/wgc.html`, `web/html/form/protocol/awg.html`, `web/html/form/protocol_legacy/awg.html`, `web/service/ovpn_range_test.go`):** Generalized user-editable IP range validation and host-interface subnet collision avoidance (`10.7.X.2-10.7.X.254` / `10.7.X.0/24` for WireGuard and `10.8.X.2-10.8.X.254` / `10.8.X.0/24` for AmneziaWG) so operators can edit or clear-to-auto-assign ranges directly in the inbound form.

## v1.11.3 — 2026-12-16

### 🐛 Fixes (Outbound Subscriptions — VLESS)
- **Fix Missing Address/Port/UUID on Add to Outbound (`web/service/outbound_sub_parser.go`, `web/assets/js/model/outbound.js`, `web/html/xray.html`, `web/service/outbound_sub_parser_test.go`):** Switched VLESS (and AnyTLS) outbound subscription parsing from legacy `vnext[]`/`servers[]` wrappers to the flat Xray outbound settings schema (`address`, `port`, `id`, `encryption`, `flow`) expected by the Outbounds table and Edit modal. Added backwards-compatible `vnext` fallback in `Outbound.VLESSSettings.fromJson`, `findOutboundAddress`, `outboundCredentialSignature`, and `addSubNodeToOutbounds` so previously cached or added VLESS outbounds also display and edit properly.

## v1.11.2 — 2026-12-14

### 🐛 Fixes (Subscription Page — iOS Safari)
- **Fix Bottom Clipping Under iPhone Address Bar (`web/html/common/page.html`, `subpage.html`, `subpage_modern.html`, `subpage_aurora.html`, `subpage_liquid_glass.html`):** Added `viewport-fit=cover`, unlocked native document scrolling on all 4 subscription templates (overriding `custom.css`'s `html, body { height: 100vh; overflow: hidden }`), and added `100dvh` + `calc(88px + env(safe-area-inset-bottom))` bottom padding so content at the bottom of the page is never hidden behind iOS Safari's bottom address bar or home indicator.

## v1.11.1 — 2026-12-14

### 🐛 Fixes (Traffic Accounting)
- **Preserve Shared `client_traffics` Row on Multi-Inbound Detach (`web/service/inbound.go`):** Fixed `DelInboundClient` and `DelInboundClientByEmail` unconditionally deleting an account's panel-wide `client_traffics` (and `client_ips`) row when detaching the account from one of multiple inbounds, which caused all remaining inbounds (Xray, L2TP, IKEv2, OpenVPN, WireGuard, etc.) to stop counting traffic and enforcing quotas for that user. Now both paths check `emailServedOutside` before deleting stats, and `addClientTraffic` self-heals missing `client_traffics` rows for live accounts automatically.

## v1.11.0 — 2026-12-13

### ✨ New: Per-Client Assigned IPs Table Modal
- **Backend Endpoint (`web/service/vpnaddressing.go`, `web/controller/addressing.go`, `web/controller/inbound.go`, `web/service/client_assigned_ips_test.go`):** Added `GET /panel/api/inbounds/clientAssignedIps/:email` (`ClientAssignedIPs`) returning one row per caller-visible inbound serving the client, with authoritative assigned tunnel IPs from `BuildVpnEmailToIPMap` (including OpenVPN UDP/TCP mirrored addresses and multi-device blocks), strictly filtered by reseller ownership.
- **Client Row Button & Modal (`web/html/modals/client_assigned_ips_modal.html`, `web/html/clients.html`, `web/html/component/clientActionIcons.html`, `web/html/inbounds.html`, `web/template_parse_test.go`):** Added an **Assigned IPs** button next to each client row opening a table showing Inbound, Protocol/Port, IP Pool/Range (UDP + TCP for OpenVPN), clickable copyable IP tags, and a **Copy All IPs** button.

## v1.10.0 — 2026-12-13

### ✨ New: Editable OpenVPN IP Range & Host-Subnet Collision Avoidance
- **Backend Validation & Auto-Avoidance (`web/service/vpnrange.go`, `web/service/ovpn_range_test.go`):** Added `hostExternalVpnSubnets` so newly allocated OpenVPN subnets automatically skip `/24` blocks occupied by active external host interfaces (such as `ovpnc-*` outbound tunnels on `10.2.0.x` / `10.3.0.x`). Added `parseOvpnUserRange` and `normalizeOvpnRangesWithHost` to validate user-edited OpenVPN ranges (`10.2.X.2-10.2.X.254` or `10.2.X.0/24` with live `10.3.X` TCP mirroring) and reject invalid prefixes or cross-inbound overlaps.
- **OpenVPN Inbound Form (`web/html/form/protocol/openvpn.html`, `web/html/form/protocol_legacy/openvpn.html`):** Made the UDP IP Range field editable with a clear-to-auto-assign action, a `Custom` button for new inbounds, and live mirrored TCP subnet preview.

### ✨ New: WireGuard & AmneziaWG QR Code on Subscription Pages
- **Config QR Support (`sub/subConfigService.go`, `web/assets/js/subscription.js`, `subpage*.html`, `web/template_parse_test.go`):** Added `QrSupported` on WireGuard (`wg-c`) and AmneziaWG (`awg`) config links, plus a QR Code button and scannable modal (with Copy Config button) across all 4 subscription themes (**Classic**, **Modern**, **Aurora**, and **Liquid Glass**).

## v1.9.33 — 2026-12-12

### 🐛 Fixes (AmneziaWG Kernel Module)
- **Linux 7.0+ `setup_udp_tunnel_sock` Compatibility (`awgsrc/src/compat/Kbuild.include`, `awgsrc/src/socket.c`):** Added header-based detection (`COMPAT_SETUP_UDP_TUNNEL_SOCK_TAKES_SOCK`) for kernels whose `setup_udp_tunnel_sock()` takes `struct sock *` instead of `struct socket *` (such as Ubuntu 26.04's Linux `7.0.0-44-generic` / `7.0.0-48-generic`), fixing DKMS compilation failures on `socket.o` while remaining fully backwards compatible with older 5.x/6.x kernels.

## v1.9.32 — 2026-12-12

### ✨ Improved: Subscription Web Page UX (Xray-Only Links + Structured VPN Credential Cards)
- **Backend Web View Split (`sub/subWebData.go`, `sub/subController.go`, `sub/subWebData_test.go`):** Filtered the browser subscription page's Individual Links list to display only real proxy/Xray protocols (`vmess`, `vless`, `trojan`, `shadowsocks`, `hysteria/2`, `anytls`, `tuic`, `naive`), keeping raw app subscription output (`GetSubs`) unchanged. Added structured `VpnCredentialCard` generation for non-Xray VPN protocols (`L2TP/IPsec`, `IKEv2`, `Cisco OpenConnect`, `SSTP`, `PPTP`, `OpenVPN`, `SSH`, and `Telegram MTProto` with one-click `tg://` link and `externalProxy` support), while file-based VPNs (`OpenVPN`, `WireGuard`, `AmneziaWG`) stay cleanly under Config Files.
- **All 4 Themes & i18n (`web/assets/js/subscription.js`, `subpage.html`, `subpage_modern.html`, `subpage_aurora.html`, `subpage_liquid_glass.html`, `web/translation/*.toml`):** Added theme-native **VPN Connection Credentials** boxes with click-to-copy fields (Server, Username, Password, PSK, Secret), Copy All button, Telegram quick-open button, and Android IKEv2 identifier hint across all 4 subscription themes and all 13 translation files.

## v1.9.31 — 2026-12-12

### ✨ New: Liquid Glass Subscription Page Theme
- **Liquid Glass Template (`web/html/settings/panel/subscription/subpage_liquid_glass.html`):** Added a responsive Apple-inspired frosted/refractive Liquid Glass theme with animated ambient light orbs, specular glass borders, circular SVG remaining-traffic ring gauge, KPI tiles, dual Download/Upload progress bar, URL/JSON/Clash segmented tabs, QR code, Android/iOS quick import, searchable individual links, config file downloads, and Smart DNS Gateway support (full Light/Dark and RTL/LTR support).
- **Theme Registration & i18n (`sub/sub.go`, `sub/subController.go`, `web/entity/entity.go`, `web/service/setting.go`, `web/html/settings/panel/subscription/general.html`, `web/translation/*.toml`, `web/template_parse_test.go`):** Registered `liquid-glass` as a selectable option in **Panel Settings → Subscription** (and `?theme=liquid-glass` preview query), updated all 13 translation files, and added template parse & SmartDNS render coverage.

## v1.9.30 — 2026-12-12

### ✨ New: Per-Row On/Off Toggle for Xray Routing Rules & Outbounds
- **Backend Safe Filtering (`web/service/xray_toggle.go`, `web/service/xray.go`, `web/service/outbound.go`, `web/service/xray_toggle_test.go`):** Added `"enabled": false` support for routing rules and outbounds. Disabled entries (along with rules targeting disabled outbounds, transitive `dialerProxy` chains, and disabled balancer `fallbackTag` references) are cleanly filtered out and the panel-only `"enabled"` key is stripped before building the live Xray config. Disabled outbounds are also skipped in batch speed tests and update proxy lists while protecting the internal `api` rule.
- **UI Switches & Visual Feedback (`web/html/settings/xray/routing.html`, `web/html/settings/xray/outbounds.html`, `web/html/xray.html`):** Added an **Enable** On/Off switch column to both Routing Rules (desktop & mobile) and Outbounds tables, dimmed disabled rows, preserved disabled state across edits, and added a warning icon on enabled rules pointing to a disabled outbound.

### 🐛 Fixes (OpenVPN)
- **Host-Local IP Collision Avoidance & Dual-Mode Subnet Display (`main.go`, `ovpn_lease_test.go`, `web/html/form/protocol/openvpn.html`, `web/html/form/protocol_legacy/openvpn.html`):** Prevented OpenVPN client leases from colliding with host-local interface IPs (such as overlapping VPN outbound/WireGuard tunnel interfaces) and updated the OpenVPN inbound form to display both UDP and TCP IP pools clearly.

## v1.9.29 — 2026-12-09

### ✨ New: 4-Step REALITY Domain Finder & Live Test Lab Wizard
- **Domain Discovery & Bulk Probe (`web/service/reality_wizard.go`, `web/service/server.go`, `web/service/reality_wizard_test.go`):** Added multi-source candidate discovery (neighbor `/24` port-443 TLS certificate SAN + PTR scanner, curated non-Cloudflare preset packs, `crt.sh` subdomain fetcher, and Tranco CSV / `.txt` parser) paired with a concurrent server-side scanner checking TLS 1.3, HTTP/2 (`h2`) ALPN, certificate validity, latency, and Cloudflare IP-range exclusion.
- **Isolated Live Test Lab & SNI Multiplexer (`web/service/reality_wizard.go`, `web/controller/server.go`, `web/controller/permission.go`, `web/controller/index.go`, `web/web.go`, `web/controller/reality_wizard_perm_test.go`):** Added an isolated temporary Xray + Go ClientHello SNI multiplexer on a chosen port (with 2-hour TTL, live per-SNI hit counters, shutdown cleanup, and `/reality-test/:token` temporary subscription endpoint) gated behind `requireInboundModify` (`PermCreateInbound || PermEditInbound`).
- **Wizard Modal & Integration (`reality_wizard_modal.html`, `reality_settings.html`, `inbound_modal.html`, `inbounds.html`):** Added a 4-step `<a-steps>` wizard accessible from both the Inbounds toolbar and the VLESS REALITY `Target` row, featuring live progress, top-15 selection, QR code / subscription link export, and one-click winner application or pre-filled VLESS REALITY inbound creation.

## v1.9.28 — 2026-12-09

### ✨ New: VLESS REALITY Target TLS 1.3 Tester & Expanded Sample Targets
- **Backend Probe (`web/service/server.go`, `web/controller/server.go`, `web/service/reality_test.go`):** Added `POST /panel/api/server/testRealityTarget` (`TestRealityTarget`) to verify from the VPS host whether a REALITY target/SNI supports TLS 1.3, HTTP/2 (`h2`) ALPN, and valid certificate matching, reporting cipher suite, certificate expiry, remote IP, and handshake latency.
- **UI & Sample Targets (`reality_settings.html`, `inbound_modal.html`, `reality_targets.js`):** Added a **TLS 1.3** check button and inline status alert next to **Target**, expanded `REALITY_TARGETS` with clean high-availability endpoints (`fonts.googleapis.com`, `ajax.googleapis.com`, `fonts.gstatic.com`, `dl.google.com`, `updates.cdn-apple.com`, `www.microsoft.com`, `learn.microsoft.com`, `www.samsung.com`, `www.cisco.com`, `www.adobe.com`), and avoided repeating the current target on randomization.

### 🐛 Fixes (Xray Routing Rules)
- **User Selector (`xray_rule_modal.html`):** Switched the routing rule **User** dropdown from `mode="tags"` to `mode="multiple"` with `show-search` and `option-filter-prop="children"` so typed search text no longer appears as a duplicate/selectable custom option alongside matching users.

## v1.9.27 — 2026-12-08

### ✨ New: Update & Geofile Download Proxy via Xray Outbound
- **Settings & UI (`entity.go`, `setting.go`, `setting.js`, `general.html`, `settings.html`, `controller/setting.go`):** Added `panelUpdateProxyOutbound` setting, `GET /panel/setting/updateProxyOutbounds` endpoint, and a searchable dropdown in **Panel Settings → General** listing configured Xray/SSH/VPN outbounds (or `Direct (No Proxy)`).
- **Proxy HTTP Client & Routing (`outbound.go`, `panelupdate.go`, `panelupload.go`, `geofile.go`):** Added `NewUpdateHTTPClient` spinning up an isolated temporary Xray SOCKS5 instance for the chosen outbound (supporting `dialerProxy` chains and SSH/VPN tunnels) across `CheckPanelUpdate`, `DownloadPanelBinary`, `StagePanelBinaryFromURL`, and `downloadGeofile`, with unit tests in `panelupdate_test.go`.

## v1.9.26 — 2026-12-08

### ✨ New: Responsive Subscription Page Themes (`modern` & `aurora`)
- **Theme Selector & Live Switching (`entity.go`, `setting.go`, `general.html`, `subController.go`):** Added `subPageTheme` (`classic`, `modern`, `aurora`) in Panel Settings → Subscription → Information (plus optional `?theme=` query preview), preserving `subpage.html` untouched as Classic and reading `subPageTheme`/`subTitle`/`subSupportUrl`/`subAnnounce` live.
- **Templates & Visual Metrics (`subpage_modern.html`, `subpage_aurora.html`, `subscription.js`):** Added two responsive templates featuring animated SVG remaining/used quota ring gauge, Download/Upload share bars, remaining days/hours countdown (supporting start-after-first-use accounts), QR switcher (`v-show` canvases), quick app import buttons, searchable individual config cards, config file downloads, and SmartDNS gateway controls.

### 🐛 Fixes (Outbounds Table Layout)
- **Column Widths & Wrapping (`xray.html`, `outbounds.html`):** Widened Outbounds columns and enabled tag wrapping so the `Traffic` pill never overlaps `Test Result`.

## v1.9.25 — 2026-12-08

### ✨ New: Single & Background Batch Speed Test in Xray Outbounds Tab
- **Service & Background Runner (`outbound.go`):** Extracted `startTempXrayForOutbound` shared setup and added `SpeedOutbound` plus sequential background batch endpoints (`StartOutboundSpeedBatch` / `StopOutboundSpeedBatch` / `GetOutboundSpeedBatchStatus`) caching per-tag Download/Upload (`Mbps`) results across navigation while preserving managed tunnel/dialerProxy synthesis.
- **Controller & UI (`xray_setting.go`, `outbounds.html`, `xray.html`):** Mounted `/panel/xray/speedOutbound*` routes and added selectable `5/15/30/50 MB` size (`30MB` default), `Speed Test All` / `Stop` controls, live progress strip, `Speed (DL / UL)` table column, per-row speed button, and unit test `TestCollectTestableOutboundsAndSpeedStatus`.

## v1.9.24 — 2026-12-08

### ✨ New: Download + Upload Speed Test (30MB Default) in Outbound Subscriptions
- **Model & Background Runner (`outbound_sub.go` model & service):** Added `DownloadMbps` / `UploadMbps` fields to `OutboundSubNode` (preserved across subscription refreshes) and implemented sequential (`workers = 1`) Download + Upload throughput probing (`speed.cloudflare.com/__down` & `__up`) bounded by selectable test size (`5MB / 15MB / 30MB / 50MB`, default `30MB`) and per-phase `12s` time cap with live per-node progress updates.
- **UI & Sorting (`subs.html`, `xray.html`, `xray_outbound_sub.go`):** Added `Speed Test` batch and per-row actions (respecting table filters and background Stop), test size selector (`30MB` default), sortable `Speed (DL / UL)` column, and unit coverage (`TestRunProxySpeedProbeAndHelpers`).

## v1.9.23 — 2026-12-07

### ✨ New: Outbound Subscriptions Checker & Importer in Xray Page
- **Saved Subscriptions & Multi-Protocol Parser (`outbound_sub.go`, `outbound_sub_parser.go`, `outbound_sub.go` model):** Added SQLite persistence (`OutboundSubscription`, `OutboundSubNode`), Base64 & plain-text link parsing (`vless`, `vmess`, `trojan`, `ss`, `hy2`, `tuic`, `anytls`, `socks`, `wireguard`), and **Refresh** support keeping earlier test metrics on unchanged links.
- **Background Batch Checker & Exit Datacenter Lookup (`ip_datacenter.go`, `xray_outbound_sub.go`):** Added multi-inbound batched Xray testing for **Check / Scan** (exit IP, country, datacenter/ASN via cached/deduped lookup, latency) and **URL Test** (latency + HTTP status code) running as a background service with Stop & live progress polling across page navigation.
- **Xray UI Section (`subs.html`, `xray.html`):** Added `Subscriptions` tab alongside `Outbounds` and `Routings` with Search, Country, Datacenter, and Status filters, filtered-scope batch testing, per-row test buttons, and duplicate-aware **Add Outbound** action marking Xray settings ready for **Save**.

## v1.9.22 — 2026-12-06

### 🐛 Fixes (TPROXY Policy Route Self-Healing)
- **Auto-restore TPROXY `ip rule` / `table 100` (`nftables.go`, `nft_icmp.go`):** Added `healVpnTproxyPolicyRoute` (using zero-fork netlink checks when healthy) inside `ApplyNftRules` and the periodic `ensureVpnHostForwardingIfDue` traffic tick whenever VPN or SmartDNS TPROXY targets are active, automatically restoring `from all fwmark 0x1 lookup 100` and `local 0.0.0.0/0 dev lo table 100` if `systemd-networkd` or `netplan` restarts flush policy rules.
- **Tests:** Added `TestHealVpnTproxyPolicyRoute` in `nftables_policyroute_test.go`.

## v1.9.21 — 2026-12-05

### ✨ New: OpenVPN Config Download Modal in Clients Page
- **Per-Client OpenVPN Endpoint (`openvpn_cert.go`, `inbound.go`):** Added `OpenVpnService.RenderClientConfigs` and `GET /panel/api/inbounds/:id/ovpn-configs` (with client ownership/permission checks) returning client `username`, `password`, and both `.ovpn` variants (`directConfig` with CA-signed client cert/key and `credConfig` with `auth-user-pass`) for each enabled transport.
- **Clients Page Download Button & Modal (`ovpn_config_modal.html`, `clientActionIcons.html`, `clientActions.html`, `clients.html`):** Added an `OpenVPN Config` download action icon on OpenVPN client memberships opening a modal with copyable credentials, download/copy actions for both `.ovpn` files, and the subscription QR block, verified with `TestOpenVpnRenderClientConfigs` and template parsing tests.

## v1.9.20 — 2026-12-05

### ✨ New: Personal Certificate (Auto-Login) + Credential `.ovpn` Profiles
- **Dual-Mode OpenVPN Server (`openvpn.go`, `openvpn_cert.go`):** Switched managed OpenVPN server configs to `verify-client-cert optional` + `auth-user-pass-optional` alongside `username-as-common-name`, enabling both certificate-authenticated and username/password clients concurrently while preserving per-user IP leasing, User Limit, and traffic accounting.
- **Per-User CA-Signed Client Certificates (`openvpn_cert.go`):** Added `OpenVpnService.GenerateClientCertConfig` to mint ECDSA P-256 client certs (`CN = username`, password/CA-bound token in `OU`) embedded cleanly via `<cert>`/`<key>` for one-click import across OpenVPN Connect (Android/iOS/Desktop) and OpenVPN CLI.
- **RADIUS & Hook Validation (`radius.go`, `main.go`):** Added HMAC-authenticated RADIUS certificate verification in `openvpn-auth`/`openvpn-connect` so disabled, expired, over-quota, or password-rotated clients are immediately rejected.
- **Subscription Downloads & Tests (`subConfigService.go`, `openvpn_cert_test.go`, `subConfigService_test.go`):** Subscription pages now offer both the personal `... (Direct)` `.ovpn` profile (when `caKey` is available) and the shared `auth-user-pass` `.ovpn` profile.

## v1.9.19 — 2026-12-05

### ✨ New: Searchable Client Email Picker in Xray Routing Rule
- **Client Email Loading (`inbound.go`, `xray_setting.go`):** Added `InboundService.GetClientEmails` (collecting deduplicated, sorted client emails from `accounts` and `client_traffics`) and included `clientEmails` in the `/panel/xray/` payload alongside `inboundTags`.
- **Multi-Select User Field (`xray.html`, `xray_rule_modal.html`):** Upgraded the Routing Rule `User` field to a searchable `<a-select mode="tags">` populated from panel accounts, static inbound clients, and existing rule values, while still allowing custom email entry and comma splitting.

## v1.9.18 — 2026-12-05

### 🐛 Fixes (Geo Categories File Dropdown)
- **Dropdown z-index & dark styling (`geo_categories_modal.html`):** Lowered modal `z-index` from `1100` to `1020`, raised the file selector dropdown (`z-index: 1200` + `:dropdown-match-select-width="false"`), and added `.dark.geo-cat-dropdown` dark theme rules so the `.dat` file dropdown list renders cleanly above the modal without clipping.

## v1.9.17 — 2026-12-05

### ✨ New: Geo Categories Browser & Rule Token Picker
- **Geo `.dat` Inspector Backend (`geo_inspect.go`, `custom_geo.go`, `inbound.go`):** Added read endpoints (`/panel/api/custom-geo/inspect/*` and `/panel/api/inbounds/geo/*`) to list installed built-in and custom `geoip`/`geosite` `.dat` files, summarize categories/counts/file metadata, and search/paginate individual domains (`domain`/`full`/`regexp`/`keyword`) and CIDRs with LRU mtime caching and filename safety checks.
- **Geo Categories Picker Modal (`geo_categories_modal.html`):** Added an interactive two-pane modal for browsing categories, inspecting entries inside each category, and inserting unique rule tokens (`geoip:<cat>`, `geosite:<cat>`, `ext:<file>:<cat>`).
- **UI Integrations:** Wired Geo picker buttons into Xray Routing Rules (`Source IPs`, `IP`, `Domain`), Xray DNS Servers (`Domains`, `Expect IPs`, `Unexpected IPs`), and SmartDNS (`Custom Domains`, `Bypass Domains` in both standard and legacy forms), with 13-locale translations and service/controller/template tests.

## v1.9.16 — 2026-12-01

### 🐛 Fixes (Smart DNS NAT Coexistence & Multi-IP NIC Binding)
- **Docker / NAT PREROUTING coexistence (`nft_icmp.go`, `nftables.go`):** Added `ensureSmartDnsNatBypass` to keep `-m mark --mark 0x1/0x1 -j ACCEPT` at position 1 in `nat PREROUTING` whenever SmartDNS TPROXY targets and `DOCKER`/`DNAT`/`REDIRECT` rules are present, preventing Docker/NPM from rewriting SmartDNS `80/443` packets after `ip vpn prerouting` TPROXYs them. Self-heals on traffic ticks and cleans up automatically when inactive or during `--uninstall`.
- **Multi-IP interface binding (`smartdns_server.go`):** When `Listen` is wildcard/empty, `resolveSmartDnsListenIPs` now binds all non-loopback, non-link-local IPv4 addresses on each active interface (`allGlobalOrPrivateIPv4s`) rather than only the first address per NIC, while continuing to avoid `127.0.0.53`/`127.0.0.54` (`systemd-resolved`).
- **Tests:** Added `TestSmartDnsNatPreroutingBypass` covering Docker DNAT bypass insertion, idempotency, Docker-restart repositioning, plain host non-interference, and cleanup.

## v1.9.15 — 2026-12-01

### 🐛 Fixes (Smart DNS UI & Subscription Page)
- **Subscription Smart DNS card rendering:** Moved `smartDnsJson` from a `<script type="application/json">` body (which Go's `html/template` double-encoded as a JS string literal, leaving `smartDns.enabled` undefined) to the `data-smartdns` attribute on `#subscription-data`, with double-parse resilience in `subscription.js`.
- **Same-origin subscription DNS requests:** Use relative `window.location.pathname` as the base for `/dns/register` and `/dns/remove` calls in `subscription.js` to avoid mixed-content blocks behind HTTPS reverse proxies (Nginx Proxy Manager).
- **Missing i18n keys in Smart DNS templates:** Replaced missing root keys `port` and `add` in the SmartDNS inbound form (rail & legacy) and client IPs modal with `pages.inbounds.port` and `create`.
- **Tests:** Added `TestSubpageSmartDnsJsonRendersAsAttributeObject` in `web/template_parse_test.go` and registered `form/smartdns` + `form/legacy/smartdns` in `TestAllTemplatesParseAndProtocolFormsDefined`.

## v1.9.14 — 2026-11-30

### ✨ New: Smart DNS Gateway (`smartdns`) protocol — built-in core
A Shecan-style smart DNS that routes selected sites through the server without any VPN client. Runs inside the panel binary (`miekg/dns`), no external daemon.

**DNS engine**
- Plain DNS over UDP/TCP (default `:53`), DNS-over-TLS (default `:853`) and DNS-over-HTTPS (default `:8053`, RFC 8484 `/dns-query` plus token path `/dns-query/<subId>`).
- Avoids the `systemd-resolved` conflict: with a wildcard listen address it binds the host's non-loopback IPs instead of `0.0.0.0:53`; an explicit listen IP (e.g. the server's public IP) is honoured. Bind failures are reported in Core logs instead of crashing.
- DoH can run as plain HTTP on `127.0.0.1` + Docker bridge gateways behind Nginx Proxy Manager, or as direct TLS. Real client IP is taken from `X-Real-IP`/`X-Forwarded-For` only when the peer is a loopback/private proxy.
- Matched domains answer with the Reply IPv4 (or External Proxy / server IP) and empty `AAAA` (no IPv6 leak); everything else is forwarded to the upstream resolvers with a small in-memory cache. Unregistered IPs get `REFUSED` unless "Public DNS Passthrough" is on.
- Optional TLS certificate per inbound (path or content, managed SSL certificates, or auto-generated).

**Domain rules**
- Preset bundles (checkboxes): AI, Dev tools, Streaming, Gaming, Social, All-except-bypass.
- Custom rules: plain/`*.` suffix, `full:`, `domain:`, `keyword:`, `regexp:`, `geosite:<tag>`, `ext:<file>.dat:<tag>`; separate bypass list (default `ext:geosite_IR.dat:ir`, `*.ir`); panel/DoH domain is bypassed automatically.
- Editable from Core Settings → Smart DNS → Edit Config (INI with `[settings]`, `[domains]`, `[bypass]`, validated before save).

**Data plane (Xray + nftables)**
- Paired Xray `dokodemo-door` (TPROXY, HTTP/TLS sniffing) per inbound on port `12300 + id`.
- nftables `ip vpn prerouting` (priority `-145`, before Docker NAT) TPROXYs only registered client IPs on the configured proxy ports (default TCP 80/443 + UDP 443); other visitors and NPM are untouched.
- Per-inbound Outbound Tag, Xray routing rules by `user:` translated to the users' registered source IPs, automatic local/panel bypass.
- Per-user traffic accounting (`smartdns_acct_in/out` counters), quota/expiry enforcement and periodic cleanup.

**Limits & access**
- Inbound and per-client speed limits (`speedlimits.json`), IP Limit with `reject` / `accept` (evict oldest) strategies, one public IP per active account, IP expiry (`ipTtlHours`), optional auto-register on authenticated DoH.
- External Proxy support (advertised endpoints and fallback reply IP).

**Subscription page**
- Smart DNS card: current IP, "Register my current IP", list/remove registered IPs, copyable DNS / DoT / DoH addresses and a DDNS-style auto-update URL.
- New endpoints: `GET <sub>/:subid/dns/status`, `POST .../dns/register`, `POST .../dns/remove`, `GET|POST .../dns/update`.

**Panel**
- New inbound form (rail and legacy dialogs), client IP management modal (Clients and Inbounds pages), endpoint column shows DNS/DoT/DoH listeners, account creation/bulk creation and TXT/PDF export support.
- Core Settings card (status, restart/stop, logs, edit config) and Overview status chip.
- Admin API: `GET /panel/api/inbounds/smartdns/presets`, `/smartdns/meta`, `/smartdns/:id/ips`, `POST /smartdns/:id/ips/add`, `POST /smartdns/ips/:ipId/del`.
- Translations added to all 13 languages.

### 🗄 Database
- New table `dns_client_ips` (auto-migrated).

### 📦 Dependencies
- `github.com/miekg/dns` and `google.golang.org/protobuf` are now direct dependencies.

### 🧪 Tests
- New SmartDNS tests (domain matcher, defaults/ports, INI round-trip, live UDP + DoH queries, IP-limit strategies), subscription and contract-test updates.
