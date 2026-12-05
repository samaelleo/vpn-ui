package service

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/router"
	"google.golang.org/protobuf/proto"
)

func writeGeoIPDatForTest(t *testing.T, dir, fileName string, entries []*router.GeoIP, minSize int) string {
	t.Helper()
	list := &router.GeoIPList{Entry: entries}
	for {
		raw, err := proto.Marshal(list)
		if err != nil {
			t.Fatalf("marshal GeoIPList: %v", err)
		}
		if len(raw) >= minSize {
			dst := filepath.Join(dir, fileName)
			if err := os.WriteFile(dst, raw, 0o600); err != nil {
				t.Fatalf("write %s: %v", dst, err)
			}
			return dst
		}
		cidrs := make([]*router.CIDR, 0, 2000)
		for i := 0; i < 2000; i++ {
			cidrs = append(cidrs, &router.CIDR{Ip: net.ParseIP("198.51.100.1").To4(), Prefix: 32})
		}
		list.Entry = append(list.Entry, &router.GeoIP{
			CountryCode: "ZZPAD",
			Cidr:        cidrs,
		})
	}
}

func writeGeositeDatForTest(t *testing.T, dir, fileName string, entries []*router.GeoSite, minSize int) string {
	t.Helper()
	list := &router.GeoSiteList{Entry: entries}
	for {
		raw, err := proto.Marshal(list)
		if err != nil {
			t.Fatalf("marshal GeoSiteList: %v", err)
		}
		if len(raw) >= minSize {
			dst := filepath.Join(dir, fileName)
			if err := os.WriteFile(dst, raw, 0o600); err != nil {
				t.Fatalf("write %s: %v", dst, err)
			}
			return dst
		}
		doms := make([]*router.Domain, 0, 1000)
		for i := 0; i < 1000; i++ {
			doms = append(doms, &router.Domain{Type: router.Domain_Domain, Value: "pad.example.test"})
		}
		list.Entry = append(list.Entry, &router.GeoSite{
			CountryCode: "ZZPAD",
			Domain:      doms,
		})
	}
}

func TestGeoInspectListFiles(t *testing.T) {
	dir := binDirForTest(t)
	ClearGeoInspectCache()

	writeGeositeDatForTest(t, dir, "geosite.dat", []*router.GeoSite{
		{CountryCode: "IR", Domain: []*router.Domain{{Type: router.Domain_Domain, Value: "ir"}}},
	}, (1<<20)+1024)
	writeGeoIPDatForTest(t, dir, "geoip.dat", []*router.GeoIP{
		{CountryCode: "IR", Cidr: []*router.CIDR{{Ip: net.ParseIP("5.52.0.0").To4(), Prefix: 16}}},
	}, (1<<20)+1024)
	writeGeositeDatForTest(t, dir, "geosite_custom.dat", []*router.GeoSite{
		{CountryCode: "OPENAI", Domain: []*router.Domain{{Type: router.Domain_Domain, Value: "chatgpt.com"}}},
	}, 128)
	writeGeoIPDatForTest(t, dir, "geoip_custom.dat", []*router.GeoIP{
		{CountryCode: "CUSTOM", Cidr: []*router.CIDR{{Ip: net.ParseIP("1.1.1.0").To4(), Prefix: 24}}},
	}, 128)

	var svc GeoInspectService

	all, err := svc.ListGeoFiles("")
	if err != nil {
		t.Fatalf("ListGeoFiles all: %v", err)
	}
	if len(all) < 4 {
		t.Fatalf("got %d files, want at least 4: %+v", len(all), all)
	}
	// Built-ins come first in builtinGeofileOrder, then sorted custom files.
	if all[0].FileName != "geosite.dat" || all[1].FileName != "geoip.dat" {
		t.Fatalf("expected built-ins first, got %+v", all[:2])
	}

	geoips, err := svc.ListGeoFiles("geoip")
	if err != nil {
		t.Fatalf("ListGeoFiles geoip: %v", err)
	}
	for _, f := range geoips {
		if f.Kind != "geoip" {
			t.Errorf("unexpected non-geoip file in geoip filter: %+v", f)
		}
	}

	geosites, err := svc.ListGeoFiles("geosite")
	if err != nil {
		t.Fatalf("ListGeoFiles geosite: %v", err)
	}
	for _, f := range geosites {
		if f.Kind != "geosite" {
			t.Errorf("unexpected non-geosite file in geosite filter: %+v", f)
		}
	}

	if _, err := svc.ListGeoFiles("invalid"); !errors.Is(err, ErrGeoInvalidKind) {
		t.Fatalf("expected ErrGeoInvalidKind, got %v", err)
	}
}

func TestGeoInspectCategoriesAndItems(t *testing.T) {
	dir := binDirForTest(t)
	ClearGeoInspectCache()

	writeGeositeDatForTest(t, dir, "geosite_test.dat", []*router.GeoSite{
		{
			CountryCode: "OPENAI",
			Domain: []*router.Domain{
				{Type: router.Domain_Domain, Value: "openai.com"},
				{Type: router.Domain_Full, Value: "chatgpt.com"},
				{Type: router.Domain_Plain, Value: "oaiusercontent"},
				{Type: router.Domain_Regex, Value: `^cdn\.openai\.com$`},
			},
		},
		{
			CountryCode: "AD",
			Domain:      []*router.Domain{{Type: router.Domain_Domain, Value: "doubleclick.net"}},
		},
	}, minDatBytes)

	writeGeoIPDatForTest(t, dir, "geoip_test.dat", []*router.GeoIP{
		{
			CountryCode: "IR",
			Cidr: []*router.CIDR{
				{Ip: net.ParseIP("5.52.0.0").To4(), Prefix: 16},
				{Ip: net.ParseIP("2001:db8::").To16(), Prefix: 32},
			},
		},
		{
			CountryCode: "US",
			Cidr: []*router.CIDR{
				{Ip: net.ParseIP("8.8.8.0").To4(), Prefix: 24},
				{Ip: net.ParseIP("1.0.0.0").To4(), Prefix: 24},
				{Ip: net.ParseIP("9.9.9.0").To4(), Prefix: 24},
			},
		},
	}, minDatBytes)

	var svc GeoInspectService

	cats, err := svc.GetGeoFileCategories("geosite_test.dat", "")
	if err != nil {
		t.Fatalf("GetGeoFileCategories geosite: %v", err)
	}
	if cats.Kind != "geosite" || len(cats.Categories) != 2 {
		t.Fatalf("unexpected geosite categories: %+v", cats)
	}
	// Sorted alphabetically: ad then openai
	if cats.Categories[0].Name != "ad" || cats.Categories[1].Name != "openai" || cats.Categories[1].Count != 4 {
		t.Fatalf("unexpected category order/count: %+v", cats.Categories)
	}

	page1, err := svc.GetGeoCategoryItems("geosite_test.dat", "", "openai", "", 0, 2)
	if err != nil {
		t.Fatalf("GetGeoCategoryItems page1: %v", err)
	}
	if page1.Total != 4 || !page1.HasMore || len(page1.Items) != 2 {
		t.Fatalf("unexpected page1 result: %+v", page1)
	}
	if page1.Items[0].Type != "domain" || page1.Items[1].Type != "full" {
		t.Fatalf("unexpected item types: %+v", page1.Items)
	}

	filtered, err := svc.GetGeoCategoryItems("geosite_test.dat", "", "openai", "regexp:", 0, 50)
	if err != nil {
		t.Fatalf("GetGeoCategoryItems filter: %v", err)
	}
	if filtered.Total != 1 || filtered.HasMore || filtered.Items[0].Value != `^cdn\.openai\.com$` {
		t.Fatalf("unexpected filtered items: %+v", filtered)
	}

	ipItems, err := svc.GetGeoCategoryItems("geoip_test.dat", "", "ir", "", 0, 50)
	if err != nil {
		t.Fatalf("GetGeoCategoryItems geoip: %v", err)
	}
	if ipItems.Total != 2 || ipItems.Items[0].Value != "5.52.0.0/16" || ipItems.Items[1].Value != "2001:db8::/32" {
		t.Fatalf("unexpected geoip items: %+v", ipItems)
	}

	if _, err := svc.GetGeoCategoryItems("geosite_test.dat", "", "nonexistent", "", 0, 10); !errors.Is(err, ErrGeoCategoryNotFound) {
		t.Fatalf("expected ErrGeoCategoryNotFound, got %v", err)
	}
}

func TestGeoInspectSecurityAndCacheInvalidation(t *testing.T) {
	dir := binDirForTest(t)
	ClearGeoInspectCache()

	var svc GeoInspectService

	for _, bad := range []string{"", "../etc/passwd.dat", `..\evil.dat`, "sub/dir.dat", "notadat.txt"} {
		if _, err := svc.GetGeoFileCategories(bad, ""); !errors.Is(err, ErrCustomGeoPathTraversal) {
			t.Errorf("GetGeoFileCategories(%q) = %v, want ErrCustomGeoPathTraversal", bad, err)
		}
	}

	if _, err := svc.GetGeoFileCategories("missing_custom.dat", ""); !errors.Is(err, ErrGeoFileNotFound) {
		t.Fatalf("expected ErrGeoFileNotFound, got %v", err)
	}

	p := writeGeositeDatForTest(t, dir, "geosite_cache.dat", []*router.GeoSite{
		{CountryCode: "CAT1", Domain: []*router.Domain{{Type: router.Domain_Full, Value: "v1-padding-to-exceed-minimum-dat-bytes-threshold.example.com"}}},
	}, minDatBytes)

	res1, err := svc.GetGeoFileCategories("geosite_cache.dat", "")
	if err != nil || len(res1.Categories) != 1 || res1.Categories[0].Name != "cat1" {
		t.Fatalf("first read failed: res=%+v err=%v", res1, err)
	}

	// Rewrite with a distinctly newer mtime and different category.
	time.Sleep(15 * time.Millisecond)
	writeGeositeDatForTest(t, dir, "geosite_cache.dat", []*router.GeoSite{
		{CountryCode: "CAT2", Domain: []*router.Domain{{Type: router.Domain_Full, Value: "v2-padding-to-exceed-minimum-dat-bytes-threshold.example.com"}}},
	}, minDatBytes)
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(p, future, future)

	res2, err := svc.GetGeoFileCategories("geosite_cache.dat", "")
	if err != nil || len(res2.Categories) != 1 || res2.Categories[0].Name != "cat2" {
		t.Fatalf("cache did not invalidate on mtime change: res=%+v err=%v", res2, err)
	}
}
