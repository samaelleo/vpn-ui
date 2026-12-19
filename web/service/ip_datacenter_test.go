package service

import (
	"sync"
	"sync/atomic"
	"testing"
)

func TestLookupExitIPMetaCachesAndDeduplicates(t *testing.T) {
	origFn := exitIPMetaLookupFn
	defer func() {
		exitIPMetaLookupFn = origFn
		exitIPMetaCache.mu.Lock()
		delete(exitIPMetaCache.entries, "198.51.100.77")
		exitIPMetaCache.mu.Unlock()
	}()

	exitIPMetaCache.mu.Lock()
	delete(exitIPMetaCache.entries, "198.51.100.77")
	exitIPMetaCache.mu.Unlock()

	var calls int32
	gate := make(chan struct{})
	exitIPMetaLookupFn = func(ip string) ExitIPMeta {
		atomic.AddInt32(&calls, 1)
		<-gate
		return ExitIPMeta{
			CountryCode: "DE",
			Datacenter:  "Hetzner Online GmbH",
			Asn:         "AS24940",
		}
	}

	var wg sync.WaitGroup
	results := make([]ExitIPMeta, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx] = LookupExitIPMeta("198.51.100.77")
		}(i)
	}
	close(gate)
	wg.Wait()

	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("expected 1 coalesced lookup call, got %d", got)
	}
	for i, m := range results {
		if m.CountryCode != "DE" || m.Datacenter != "Hetzner Online GmbH" || m.Asn != "AS24940" {
			t.Errorf("result[%d] = %+v", i, m)
		}
	}

	// Subsequent call hits 24h TTL cache without invoking lookup function.
	cached := LookupExitIPMeta("198.51.100.77")
	if cached.Datacenter != "Hetzner Online GmbH" {
		t.Errorf("unexpected cached meta: %+v", cached)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Errorf("expected cached hit without new call, got %d calls", got)
	}

	// Private / loopback / invalid IPs skip provider lookup immediately.
	if meta := LookupExitIPMeta("127.0.0.1"); meta.CountryCode != "" || meta.Datacenter != "" {
		t.Errorf("expected empty meta for loopback IP, got %+v", meta)
	}
}

func TestFormatDatacenterLabel(t *testing.T) {
	dc, asn := formatDatacenterLabel("DigitalOcean, LLC", "DigitalOcean", "14061")
	if dc != "DigitalOcean, LLC" || asn != "AS14061" {
		t.Errorf("got dc=%q asn=%q", dc, asn)
	}

	dc2, asn2 := formatDatacenterLabel("", "Cloudflare, Inc.", "AS13335")
	if dc2 != "Cloudflare, Inc." || asn2 != "AS13335" {
		t.Errorf("got dc2=%q asn2=%q", dc2, asn2)
	}
}
