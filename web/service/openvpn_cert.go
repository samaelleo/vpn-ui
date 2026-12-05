package service

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

const OvpnCertRadiusProofPrefix = "__ovpn_cert__:"

var ErrOpenVpnNoCaKey = errors.New("openvpn CA private key is not available for per-user certificate signing")

type ovpnClientCertPair struct {
	certPEM string
	keyPEM  string
}

// OpenVpnCertToken derives a deterministic credential-binding tag embedded in the
// per-user client certificate's OU field so password resets or CA rotations
// automatically invalidate previously issued .ovpn certificates without a CRL.
func OpenVpnCertToken(caCertPEM, username, password string) string {
	caMaterial := []byte(strings.TrimSpace(caCertPEM))
	if block, _ := pem.Decode(caMaterial); block != nil {
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil && len(cert.Raw) > 0 {
			caMaterial = cert.Raw
		}
	}
	h := sha256.New()
	h.Write([]byte("ovpn-cert-v1:"))
	h.Write(caMaterial)
	h.Write([]byte{0})
	h.Write([]byte(strings.TrimSpace(username)))
	h.Write([]byte{0})
	h.Write([]byte(password))
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:16])
}

// OpenVpnRadiusCertProof produces an HMAC proof authenticated by the local RADIUS
// shared secret so OpenVPN hook subprocesses can validate cert-only users via
// RADIUS without allowing remote users to spoof certificate auth with a password.
func OpenVpnRadiusCertProof(secret []byte, inboundID int, certCN, certOU string) string {
	mac := hmac.New(sha256.New, secret)
	fmt.Fprintf(mac, "ovpn-cert:%d:%s:%s", inboundID, strings.TrimSpace(certCN), strings.TrimSpace(certOU))
	return OvpnCertRadiusProofPrefix + hex.EncodeToString(mac.Sum(nil))
}

func parseOpenVpnCaPair(caCertPEM, caKeyPEM string) (*x509.Certificate, crypto.Signer, error) {
	certBlock, _ := pem.Decode([]byte(strings.TrimSpace(caCertPEM)))
	if certBlock == nil {
		return nil, nil, errors.New("invalid CA certificate PEM")
	}
	caCert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA certificate: %w", err)
	}

	keyBlock, _ := pem.Decode([]byte(strings.TrimSpace(caKeyPEM)))
	if keyBlock == nil {
		return nil, nil, errors.New("invalid CA private key PEM")
	}
	if ecKey, err := x509.ParseECPrivateKey(keyBlock.Bytes); err == nil {
		return caCert, ecKey, nil
	}
	if pkcs8Key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes); err == nil {
		if signer, ok := pkcs8Key.(crypto.Signer); ok {
			return caCert, signer, nil
		}
	}
	if rsaKey, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes); err == nil {
		return caCert, rsaKey, nil
	}
	return nil, nil, errors.New("unsupported CA private key format")
}

func (s *OpenVpnService) clientCertSigningMaterial(settings *openvpnSettings) (caCertPEM, caKeyPEM string) {
	if !settings.useCertFiles() {
		return settings.CaCert, settings.CaKey
	}
	caPath := strings.TrimSpace(settings.CaCertFile)
	if caPath != "" {
		if b, err := os.ReadFile(caPath); err == nil {
			caCertPEM = string(b)
		}
	}
	if strings.TrimSpace(settings.CaKey) != "" {
		caKeyPEM = settings.CaKey
	} else if caPath != "" {
		keyCandidate := strings.TrimSuffix(caPath, ".crt") + ".key"
		if keyCandidate != caPath {
			if b, err := os.ReadFile(keyCandidate); err == nil {
				caKeyPEM = string(b)
			}
		}
	}
	return caCertPEM, caKeyPEM
}

func signOpenVpnClientCert(caCertPEM, caKeyPEM, username, password string) (*ovpnClientCertPair, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return nil, errors.New("username is required for client certificate")
	}
	if strings.TrimSpace(caKeyPEM) == "" {
		return nil, ErrOpenVpnNoCaKey
	}
	caCert, caSigner, err := parseOpenVpnCaPair(caCertPEM, caKeyPEM)
	if err != nil {
		return nil, err
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 127)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}
	if serial.Sign() <= 0 {
		serial = big.NewInt(10)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate client key: %w", err)
	}

	notAfter := caCert.NotAfter
	if notAfter.IsZero() {
		notAfter = time.Now().Add(10 * 365 * 24 * time.Hour)
	}

	token := OpenVpnCertToken(caCertPEM, username, password)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization:       []string{"vpn-ui"},
			OrganizationalUnit: []string{token},
			CommonName:         username,
		},
		NotBefore:   time.Now().Add(-24 * time.Hour),
		NotAfter:    notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &priv.PublicKey, caSigner)
	if err != nil {
		return nil, fmt.Errorf("sign client certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal client key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	return &ovpnClientCertPair{
		certPEM: strings.TrimSpace(string(certPEM)),
		keyPEM:  strings.TrimSpace(string(keyPEM)),
	}, nil
}

// GenerateClientCertConfig renders an auto-login .ovpn profile embedding a CA-signed
// client certificate and private key for username without requiring an auth-user-pass prompt.
func (s *OpenVpnService) GenerateClientCertConfig(inbound *model.Inbound, proto, panelHost, username, password string) (string, error) {
	settings, err := s.parseSettings(inbound)
	if err != nil {
		return "", err
	}
	caCertPEM, caKeyPEM := s.clientCertSigningMaterial(settings)
	pair, err := signOpenVpnClientCert(caCertPEM, caKeyPEM, username, password)
	if err != nil {
		return "", err
	}
	return s.generateClientConfig(inbound, proto, panelHost, pair)
}

// OpenVpnClientConfigArtifact holds both the auto-login certificate .ovpn profile
// and the username/password .ovpn profile for one transport of an OpenVPN inbound.
type OpenVpnClientConfigArtifact struct {
	Proto          string `json:"proto"`
	Username       string `json:"username"`
	Password       string `json:"password"`
	DirectFilename string `json:"directFilename,omitempty"`
	DirectConfig   string `json:"directConfig,omitempty"`
	CredFilename   string `json:"credFilename"`
	CredConfig     string `json:"credConfig"`
}

var ovpnSafeFilenamePattern = regexp.MustCompile(`[^A-Za-z0-9_.-]+`)

// RenderClientConfigs builds the per-client OpenVPN profiles (direct cert-based
// auto-login when caKey is available, plus auth-user-pass fallback) across each
// enabled transport on inbound.
func (s *OpenVpnService) RenderClientConfigs(inbound *model.Inbound, email, panelHost string) ([]OpenVpnClientConfigArtifact, error) {
	if inbound == nil || inbound.Protocol != model.OPENVPN {
		return nil, errors.New("inbound is not OpenVPN")
	}
	clients, err := s.inboundService.GetClients(inbound)
	if err != nil {
		return nil, err
	}
	target := strings.TrimSpace(email)
	var matched *model.Client
	for i := range clients {
		c := &clients[i]
		if strings.TrimSpace(c.Email) == target || strings.TrimSpace(c.ID) == target {
			matched = c
			break
		}
	}
	if matched == nil && target != "" {
		for i := range clients {
			c := &clients[i]
			if strings.EqualFold(strings.TrimSpace(c.Email), target) || strings.EqualFold(strings.TrimSpace(c.ID), target) {
				matched = c
				break
			}
		}
	}
	if matched == nil {
		return nil, fmt.Errorf("client %q not found on inbound %d", target, inbound.Id)
	}

	username := strings.TrimSpace(matched.ID)
	if username == "" {
		username = strings.TrimSpace(matched.Email)
	}
	safeBase := strings.Trim(ovpnSafeFilenamePattern.ReplaceAllString(username, "_"), "._-")
	if safeBase == "" {
		safeBase = "client"
	}

	artifacts := make([]OpenVpnClientConfigArtifact, 0, 2)
	for _, proto := range []string{"udp", "tcp"} {
		credCfg, err := s.GenerateClientConfig(inbound, proto, panelHost)
		if err != nil {
			continue
		}
		art := OpenVpnClientConfigArtifact{
			Proto:        proto,
			Username:     username,
			Password:     matched.Password,
			CredFilename: fmt.Sprintf("%s-%s.ovpn", safeBase, proto),
			CredConfig:   credCfg,
		}
		if username != "" {
			if directCfg, err := s.GenerateClientCertConfig(inbound, proto, panelHost, username, matched.Password); err == nil {
				art.DirectFilename = fmt.Sprintf("%s-%s-direct.ovpn", safeBase, proto)
				art.DirectConfig = directCfg
			}
		}
		artifacts = append(artifacts, art)
	}
	return artifacts, nil
}
