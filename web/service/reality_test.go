package service

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestNormalizeRealityTarget(t *testing.T) {
	tests := []struct {
		target   string
		sni      string
		wantAddr string
		wantSNI  string
		wantErr  bool
	}{
		{"www.apple.com:443", "www.apple.com", "www.apple.com:443", "www.apple.com", false},
		{"fonts.googleapis.com", "", "fonts.googleapis.com:443", "fonts.googleapis.com", false},
		{"https://dl.google.com/chrome", "dl.google.com,www.google.com", "dl.google.com:443", "dl.google.com", false},
		{"", "www.apple.com", "", "", true},
		{"www.apple.com:99999", "", "", "", true},
		{"www.apple.com:abc", "", "", "", true},
	}

	for _, tc := range tests {
		addr, sni, err := normalizeRealityTarget(tc.target, tc.sni)
		if tc.wantErr {
			if err == nil {
				t.Errorf("normalizeRealityTarget(%q, %q) expected error, got addr=%q sni=%q", tc.target, tc.sni, addr, sni)
			}
			continue
		}
		if err != nil {
			t.Errorf("normalizeRealityTarget(%q, %q) unexpected error: %v", tc.target, tc.sni, err)
			continue
		}
		if addr != tc.wantAddr || sni != tc.wantSNI {
			t.Errorf("normalizeRealityTarget(%q, %q) = (%q, %q), want (%q, %q)", tc.target, tc.sni, addr, sni, tc.wantAddr, tc.wantSNI)
		}
	}
}

func makeRealityTestCert(t *testing.T, dnsNames ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IsCA:         true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        parsed,
	}, pool
}

func startTestTLSServer(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestRealityTargetProbe(t *testing.T) {
	cert, roots := makeRealityTestCert(t, "reality.test")

	t.Run("tls13_with_h2_compatible", func(t *testing.T) {
		addr := startTestTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2", "http/1.1"},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
		})
		res, err := testRealityTarget(addr, "reality.test", roots)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Error != "" || !res.TLS13 || !res.H2 || !res.Compatible {
			t.Fatalf("expected compatible TLS 1.3 + h2 result, got %+v", res)
		}
	})

	t.Run("tls13_without_h2", func(t *testing.T) {
		addr := startTestTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"http/1.1"},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
		})
		res, err := testRealityTarget(addr, "reality.test", roots)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Error != "" || !res.TLS13 || res.H2 || res.Compatible {
			t.Fatalf("expected TLS 1.3 without h2 to be non-compatible, got %+v", res)
		}
	})

	t.Run("tls12_only_incompatible", func(t *testing.T) {
		addr := startTestTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2"},
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
		})
		res, err := testRealityTarget(addr, "reality.test", roots)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Error != "" || res.TLS13 || res.TLSVersion != "TLS 1.2" || res.Compatible {
			t.Fatalf("expected TLS 1.2 non-compatible result, got %+v", res)
		}
	})

	t.Run("sni_mismatch_reports_error", func(t *testing.T) {
		addr := startTestTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2"},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
		})
		res, err := testRealityTarget(addr, "wrong.test", roots)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Error == "" || res.Compatible {
			t.Fatalf("expected handshake error on SNI mismatch, got %+v", res)
		}
	})
}
