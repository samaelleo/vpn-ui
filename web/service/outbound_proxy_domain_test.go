package service

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestUpdateProxyDomain_Normalize(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"   ", ""},
		{"gh.example.com", "https://gh.example.com"},
		{"gh.example.com/", "https://gh.example.com"},
		{"https://gh.example.com///", "https://gh.example.com"},
		{"http://127.0.0.1:8080/prefix/", "http://127.0.0.1:8080/prefix"},
		{"https://", ""},
		{"ftp://gh.example.com", ""},
	}
	for _, tc := range cases {
		if got := normalizeUpdateProxyDomain(tc.in); got != tc.want {
			t.Errorf("normalizeUpdateProxyDomain(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestUpdateProxyDomain_Rewrite(t *testing.T) {
	proxyBase := "https://gh.example.com"
	cases := []struct {
		raw  string
		ok   bool
		want string
	}{
		{
			raw:  "https://github.com/samaelleo/vpn-ui/releases/download/v1.19.0/vpn-ui-amd64?foo=1",
			ok:   true,
			want: "https://gh.example.com/https://github.com/samaelleo/vpn-ui/releases/download/v1.19.0/vpn-ui-amd64?foo=1",
		},
		{
			raw:  "https://api.github.com/repos/samaelleo/vpn-ui/releases/latest",
			ok:   true,
			want: "https://gh.example.com/https://api.github.com/repos/samaelleo/vpn-ui/releases/latest",
		},
		{
			raw:  "https://objects.githubusercontent.com/some/asset",
			ok:   true,
			want: "https://gh.example.com/https://objects.githubusercontent.com/some/asset",
		},
		{
			// Must not double-wrap redirects already targeting the proxy domain.
			raw:  "https://gh.example.com/https://github.com/a/b",
			ok:   false,
			want: "https://gh.example.com/https://github.com/a/b",
		},
		{
			// Non-GitHub hosts remain untouched.
			raw:  "https://example.org/file.bin",
			ok:   false,
			want: "https://example.org/file.bin",
		},
	}

	for _, tc := range cases {
		u, err := url.Parse(tc.raw)
		if err != nil {
			t.Fatalf("parse %q: %v", tc.raw, err)
		}
		got, ok := rewriteURLWithProxyDomain(u, proxyBase)
		if ok != tc.ok {
			t.Errorf("rewriteURLWithProxyDomain(%q) ok=%v, want %v", tc.raw, ok, tc.ok)
		}
		if got.String() != tc.want {
			t.Errorf("rewriteURLWithProxyDomain(%q) = %q, want %q", tc.raw, got.String(), tc.want)
		}
	}
}

func TestUpdateProxyDomain_RoundTripper(t *testing.T) {
	var gotURI string
	var gotHost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotURI = r.RequestURI
		gotHost = r.Host
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	srvURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse test server url: %v", err)
	}

	client := &http.Client{
		Transport: &githubProxyDomainTransport{
			base:      http.DefaultTransport,
			proxyBase: srv.URL,
		},
	}
	target := "https://github.com/samaelleo/vpn-ui/releases/latest/download/vpn-ui-amd64"
	resp, err := client.Get(target)
	if err != nil {
		t.Fatalf("GET through proxy domain transport: %v", err)
	}
	defer resp.Body.Close()

	wantURI := "/" + target
	if gotURI != wantURI {
		t.Fatalf("RequestURI = %q, want %q", gotURI, wantURI)
	}
	if gotHost != srvURL.Host {
		t.Fatalf("Host = %q, want %q", gotHost, srvURL.Host)
	}
}
