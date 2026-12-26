package service

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestServerTime_ParseSNTPTransmitTime(t *testing.T) {
	target := time.Date(2026, 12, 26, 16, 45, 30, 500_000_000, time.UTC)
	pkt := make([]byte, 48)
	binary.BigEndian.PutUint32(pkt[40:44], uint32(target.Unix()+ntpEpochOffsetSeconds))
	binary.BigEndian.PutUint32(pkt[44:48], 0x80000000) // 0.5 seconds

	got, ok := parseSNTPTransmitTime(pkt)
	if !ok {
		t.Fatal("expected valid SNTP timestamp")
	}
	if !got.Equal(target) {
		t.Fatalf("got %v, want %v", got, target)
	}

	if _, ok := parseSNTPTransmitTime(make([]byte, 48)); ok {
		t.Fatal("expected zero timestamp to be rejected")
	}
	if _, ok := parseSNTPTransmitTime(make([]byte, 20)); ok {
		t.Fatal("expected short packet to be rejected")
	}
}

func TestServerTime_ClassifyClockStatus(t *testing.T) {
	cases := []struct {
		name          string
		ntpSynced     bool
		offsetChecked bool
		offsetMs      int64
		want          string
	}{
		{"sntp ok positive", false, true, 1200, "synced"},
		{"sntp ok negative", false, true, -5000, "synced"},
		{"sntp drift positive", true, true, 5001, "drift"},
		{"sntp drift negative", true, true, -12000, "drift"},
		{"systemd fallback synced", true, false, 0, "synced"},
		{"unsynced", false, false, 0, "unsynced"},
	}
	for _, tc := range cases {
		if got := classifyClockStatus(tc.ntpSynced, tc.offsetChecked, tc.offsetMs); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestServerTime_ParseTimedatectlShowOutput(t *testing.T) {
	en, syn := parseTimedatectlShowOutput("yes\nyes\n")
	if !en || !syn {
		t.Fatalf("expected yes/yes -> true/true, got %v/%v", en, syn)
	}
	en, syn = parseTimedatectlShowOutput("yes\nno\n")
	if !en || syn {
		t.Fatalf("expected yes/no -> true/false, got %v/%v", en, syn)
	}
	en, syn = parseTimedatectlShowOutput("")
	if en || syn {
		t.Fatalf("expected empty -> false/false, got %v/%v", en, syn)
	}
}
