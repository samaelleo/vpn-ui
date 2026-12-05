package service

import (
	"crypto/hmac"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func extractPEMBlock(t *testing.T, ovpn, tag string) string {
	t.Helper()
	openTag := "<" + tag + ">"
	closeTag := "</" + tag + ">"
	start := strings.Index(ovpn, openTag)
	end := strings.Index(ovpn, closeTag)
	if start < 0 || end < 0 || end <= start+len(openTag) {
		t.Fatalf("missing <%s> block in ovpn:\n%s", tag, ovpn)
	}
	return strings.TrimSpace(ovpn[start+len(openTag) : end])
}

func testOpenVpnInbound(t *testing.T, withCaKey bool) *model.Inbound {
	t.Helper()
	var svc OpenVpnService
	caCert, caKey, srvCert, srvKey, tlsCrypt, err := svc.GenerateSelfSignedCA()
	if err != nil {
		t.Fatalf("GenerateSelfSignedCA: %v", err)
	}
	if !withCaKey {
		caKey = ""
	}
	settingsMap := map[string]any{
		"udpEnable":    true,
		"tcpEnable":    false,
		"caCert":       caCert,
		"caKey":        caKey,
		"serverCert":   srvCert,
		"serverKey":    srvKey,
		"tlsCrypt":     tlsCrypt,
		"friendlyName": "TestVPN",
	}
	rawSettings, err := json.Marshal(settingsMap)
	if err != nil {
		t.Fatalf("marshal settings: %v", err)
	}
	return &model.Inbound{
		Id:       11,
		Remark:   "edge",
		Protocol: model.OPENVPN,
		Port:     1194,
		Listen:   "203.0.113.10",
		Settings: string(rawSettings),
	}
}

func TestOpenVpnServerConfigEnablesDualAuth(t *testing.T) {
	in := testOpenVpnInbound(t, true)
	var svc OpenVpnService
	settings, err := svc.parseSettings(in)
	if err != nil {
		t.Fatalf("parseSettings: %v", err)
	}
	conf := svc.buildServerConfig(in, settings, "udp", in.Port, "/opt/vpn-ui/vpn-ui-amd64")
	for _, want := range []string{
		"verify-client-cert optional",
		"auth-user-pass-optional",
		"username-as-common-name",
		"auth-user-pass-verify",
		"client-connect",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("server config missing %q:\n%s", want, conf)
		}
	}
}

func TestGenerateClientCertConfigAndSharedConfig(t *testing.T) {
	in := testOpenVpnInbound(t, true)
	var svc OpenVpnService

	shared, err := svc.GenerateClientConfig(in, "udp", "vpn.example.com")
	if err != nil {
		t.Fatalf("GenerateClientConfig: %v", err)
	}
	if !strings.Contains(shared, "auth-user-pass\n") || !strings.Contains(shared, "setenv CLIENT_CERT 0\n") {
		t.Fatalf("shared profile missing auth-user-pass / CLIENT_CERT 0:\n%s", shared)
	}
	if strings.Contains(shared, "<cert>") || strings.Contains(shared, "<key>") {
		t.Fatalf("shared profile unexpectedly carries client cert/key:\n%s", shared)
	}

	personal, err := svc.GenerateClientCertConfig(in, "udp", "vpn.example.com", "alice", "secret1")
	if err != nil {
		t.Fatalf("GenerateClientCertConfig: %v", err)
	}
	if strings.Contains(personal, "auth-user-pass") || strings.Contains(personal, "CLIENT_CERT 0") {
		t.Fatalf("personal cert profile must omit auth-user-pass and CLIENT_CERT 0:\n%s", personal)
	}
	if !strings.Contains(personal, `setenv FRIENDLY_NAME "TestVPN (Direct)"`) {
		t.Fatalf("expected direct friendly name in personal profile:\n%s", personal)
	}

	caPEM := extractPEMBlock(t, personal, "ca")
	certPEM := extractPEMBlock(t, personal, "cert")
	_ = extractPEMBlock(t, personal, "key")

	caBlock, _ := pem.Decode([]byte(caPEM))
	certBlock, _ := pem.Decode([]byte(certPEM))
	if caBlock == nil || certBlock == nil {
		t.Fatalf("failed to decode CA or client certificate PEM")
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		t.Fatalf("parse ca cert: %v", err)
	}
	clientCert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		t.Fatalf("parse client cert: %v", err)
	}
	if err := clientCert.CheckSignatureFrom(caCert); err != nil {
		t.Fatalf("client cert not signed by inbound CA: %v", err)
	}
	if clientCert.Subject.CommonName != "alice" {
		t.Fatalf("CommonName = %q, want alice", clientCert.Subject.CommonName)
	}
	wantOU := OpenVpnCertToken(caPEM, "alice", "secret1")
	if len(clientCert.Subject.OrganizationalUnit) != 1 || clientCert.Subject.OrganizationalUnit[0] != wantOU {
		t.Fatalf("OU = %v, want [%s]", clientCert.Subject.OrganizationalUnit, wantOU)
	}
	if rotated := OpenVpnCertToken(caPEM, "alice", "secret2"); rotated == wantOU {
		t.Fatalf("cert token did not change on password rotation")
	}

	noKeyIn := testOpenVpnInbound(t, false)
	if _, err := svc.GenerateClientCertConfig(noKeyIn, "udp", "vpn.example.com", "alice", "secret1"); !errors.Is(err, ErrOpenVpnNoCaKey) {
		t.Fatalf("expected ErrOpenVpnNoCaKey when caKey is empty, got %v", err)
	}
}

func TestOpenVpnRadiusCertProof(t *testing.T) {
	sec := []byte("0123456789abcdef0123456789abcdef")
	p1 := OpenVpnRadiusCertProof(sec, 11, "alice", "token1")
	p2 := OpenVpnRadiusCertProof(sec, 11, "alice", "token1")
	if !hmac.Equal([]byte(p1), []byte(p2)) {
		t.Fatalf("proof not deterministic")
	}
	if p1 == OpenVpnRadiusCertProof(sec, 12, "alice", "token1") {
		t.Fatalf("proof did not bind inboundID")
	}
	if p1 == OpenVpnRadiusCertProof([]byte("othersecret"), 11, "alice", "token1") {
		t.Fatalf("proof did not bind secret")
	}
}

func TestOpenVpnRenderClientConfigs(t *testing.T) {
	var svc OpenVpnService
	caCert, caKey, srvCert, srvKey, tlsCrypt, err := svc.GenerateSelfSignedCA()
	if err != nil {
		t.Fatalf("GenerateSelfSignedCA: %v", err)
	}
	raw, _ := json.Marshal(map[string]any{
		"udpEnable":  true,
		"tcpEnable":  false,
		"caCert":     caCert,
		"caKey":      caKey,
		"serverCert": srvCert,
		"serverKey":  srvKey,
		"tlsCrypt":   tlsCrypt,
		"clients": []map[string]any{
			{"id": "alice_vpn", "password": "pw1", "email": "alice", "enable": true},
		},
	})
	in := &model.Inbound{
		Id:       11,
		Remark:   "edge",
		Protocol: model.OPENVPN,
		Port:     1194,
		Listen:   "203.0.113.10",
		Settings: string(raw),
	}

	arts, err := svc.RenderClientConfigs(in, "alice", "vpn.example.com")
	if err != nil {
		t.Fatalf("RenderClientConfigs: %v", err)
	}
	if len(arts) != 1 {
		t.Fatalf("expected 1 transport artifact (udp), got %d", len(arts))
	}
	a := arts[0]
	if a.Proto != "udp" || a.Username != "alice_vpn" || a.Password != "pw1" {
		t.Fatalf("unexpected credentials/proto: %+v", a)
	}
	if a.DirectFilename != "alice_vpn-udp-direct.ovpn" || !strings.Contains(a.DirectConfig, "<cert>") {
		t.Fatalf("expected direct cert .ovpn, got filename=%q", a.DirectFilename)
	}
	if a.CredFilename != "alice_vpn-udp.ovpn" || !strings.Contains(a.CredConfig, "auth-user-pass") {
		t.Fatalf("expected credential .ovpn, got filename=%q", a.CredFilename)
	}
}
