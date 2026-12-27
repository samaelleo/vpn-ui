package service

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
)

const (
	ntpEpochOffsetSeconds = 2208988800 // seconds between 1900-01-01 and 1970-01-01
	serverTimeCacheTTL    = 60 * time.Second
	serverTimeDriftLimit  = 5000 // ms threshold before clock is flagged as drifted
)

var defaultSNTPServers = []string{
	"time.cloudflare.com:123",
	"pool.ntp.org:123",
	"time.google.com:123",
}

// ServerTimeInfo summarizes the host clock, timezone, NTP sync state, and SNTP offset.
type ServerTimeInfo struct {
	ServerUnixMs  int64  `json:"serverUnixMs"`
	Formatted     string `json:"formatted"`
	Timezone      string `json:"timezone"`
	TzOffsetSec   int    `json:"tzOffsetSec"`
	NtpEnabled    bool   `json:"ntpEnabled"`
	NtpSynced     bool   `json:"ntpSynced"`
	OffsetMs      int64  `json:"offsetMs"`
	OffsetChecked bool   `json:"offsetChecked"`
	NtpSource     string `json:"ntpSource"`
	Status        string `json:"status"` // "synced" | "drift" | "unsynced"
	CheckedAt     int64  `json:"checkedAt"`
}

var serverTimeCache struct {
	mu      sync.Mutex
	info    *ServerTimeInfo
	fetched time.Time
}

func formatTimezoneWithName(now time.Time, label string) string {
	name, offsetSec := now.Zone()
	sign := "+"
	if offsetSec < 0 {
		sign = "-"
		offsetSec = -offsetSec
	}
	h := offsetSec / 3600
	m := (offsetSec % 3600) / 60
	if label == "" {
		label = name
	}
	if label == "" {
		label = "UTC"
	}
	return fmt.Sprintf("%s (%s%02d:%02d)", label, sign, h, m)
}

func formatTimezone(now time.Time) string {
	return formatTimezoneWithName(now, "")
}

// panelTimeNow returns the current time in the panel's configured Time Zone
// (falling back to time.Local when unset or when the DB is unavailable).
func panelTimeNow() (time.Time, int, string) {
	loc := time.Local
	label := ""
	if database.GetDB() != nil {
		if configured, err := (&SettingService{}).GetTimeLocation(); err == nil && configured != nil {
			loc = configured
			if configured != time.Local {
				label = configured.String()
			}
		}
	}
	now := time.Now().In(loc)
	_, offsetSec := now.Zone()
	return now, offsetSec, formatTimezoneWithName(now, label)
}

// parseSNTPTransmitTime converts an RFC 4330 64-bit NTP timestamp (bytes 40..47)
// into a Go time.Time (UTC). Returns zero time when the server sends 0.
func parseSNTPTransmitTime(packet []byte) (time.Time, bool) {
	if len(packet) < 48 {
		return time.Time{}, false
	}
	secs := binary.BigEndian.Uint32(packet[40:44])
	frac := binary.BigEndian.Uint32(packet[44:48])
	if secs == 0 && frac == 0 {
		return time.Time{}, false
	}
	if int64(secs) < ntpEpochOffsetSeconds {
		return time.Time{}, false
	}
	unixSec := int64(secs) - ntpEpochOffsetSeconds
	nsec := (int64(frac) * 1e9) >> 32
	return time.Unix(unixSec, nsec).UTC(), true
}

func querySNTPServer(addr string, timeout time.Duration) (int64, bool) {
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return 0, false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// SNTP v4 client request: LI=0, VN=4, Mode=3 -> 0x23
	req := make([]byte, 48)
	req[0] = 0x23

	t1 := time.Now()
	if _, err := conn.Write(req); err != nil {
		return 0, false
	}
	resp := make([]byte, 48)
	n, err := conn.Read(resp)
	t2 := time.Now()
	if err != nil || n < 48 {
		return 0, false
	}
	ntpTime, ok := parseSNTPTransmitTime(resp[:n])
	if !ok {
		return 0, false
	}
	// Offset = server clock minus NTP reference clock (midpoint approximation).
	offset1 := t1.Sub(ntpTime)
	offset2 := t2.Sub(ntpTime)
	return ((offset1 + offset2) / 2).Milliseconds(), true
}

func querySNTPOffset(servers []string, timeout time.Duration) (offsetMs int64, source string, ok bool) {
	for _, srv := range servers {
		if off, valid := querySNTPServer(srv, timeout); valid {
			return off, srv, true
		}
	}
	return 0, "", false
}

// parseTimedatectlShowOutput parses `timedatectl show -p NTP -p NTPSynchronized --value`.
func parseTimedatectlShowOutput(out string) (ntpEnabled, ntpSynced bool) {
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(out, "\r\n", "\n")), "\n")
	if len(lines) >= 1 {
		ntpEnabled = strings.EqualFold(strings.TrimSpace(lines[0]), "yes")
	}
	if len(lines) >= 2 {
		ntpSynced = strings.EqualFold(strings.TrimSpace(lines[1]), "yes")
	}
	return ntpEnabled, ntpSynced
}

func readSystemdTimeSyncStatus() (ntpEnabled, ntpSynced bool) {
	if _, err := exec.LookPath("timedatectl"); err != nil {
		return false, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "timedatectl", "show", "-p", "NTP", "-p", "NTPSynchronized", "--value").Output()
	if err != nil {
		return false, false
	}
	return parseTimedatectlShowOutput(string(out))
}

func classifyClockStatus(ntpSynced, offsetChecked bool, offsetMs int64) string {
	if offsetChecked {
		abs := offsetMs
		if abs < 0 {
			abs = -abs
		}
		if abs <= serverTimeDriftLimit {
			return "synced"
		}
		return "drift"
	}
	if ntpSynced {
		return "synced"
	}
	return "unsynced"
}

// GetServerTimeInfo returns the host clock and NTP sync status, caching the
// external SNTP probe for 60s unless forceRefresh is true.
func (s *ServerService) GetServerTimeInfo(forceRefresh bool) *ServerTimeInfo {
	serverTimeCache.mu.Lock()
	cached := serverTimeCache.info
	fresh := cached != nil && time.Since(serverTimeCache.fetched) < serverTimeCacheTTL
	serverTimeCache.mu.Unlock()

	if !forceRefresh && fresh {
		now, offsetSec, tzLabel := panelTimeNow()
		cp := *cached
		cp.ServerUnixMs = now.UnixMilli()
		cp.Formatted = now.Format("2006-01-02 15:04:05")
		cp.Timezone = tzLabel
		cp.TzOffsetSec = offsetSec
		return &cp
	}

	ntpEnabled, ntpSynced := readSystemdTimeSyncStatus()
	offsetMs, source, offsetChecked := querySNTPOffset(defaultSNTPServers, 2*time.Second)
	now, offsetSec, tzLabel := panelTimeNow()
	info := &ServerTimeInfo{
		ServerUnixMs:  now.UnixMilli(),
		Formatted:     now.Format("2006-01-02 15:04:05"),
		Timezone:      tzLabel,
		TzOffsetSec:   offsetSec,
		NtpEnabled:    ntpEnabled,
		NtpSynced:     ntpSynced,
		OffsetMs:      offsetMs,
		OffsetChecked: offsetChecked,
		NtpSource:     source,
		Status:        classifyClockStatus(ntpSynced, offsetChecked, offsetMs),
		CheckedAt:     now.UnixMilli(),
	}

	serverTimeCache.mu.Lock()
	serverTimeCache.info = info
	serverTimeCache.fetched = now
	serverTimeCache.mu.Unlock()

	cp := *info
	return &cp
}

// SyncServerTime enables NTP via timedatectl and triggers an immediate step/resync
// using chrony or systemd-timesyncd when available, then returns refreshed status.
func (s *ServerService) SyncServerTime() (*ServerTimeInfo, error) {
	var errs []string
	run := func(name string, args ...string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return exec.CommandContext(ctx, name, args...).Run()
	}

	if _, err := exec.LookPath("timedatectl"); err == nil {
		if err := run("timedatectl", "set-ntp", "true"); err != nil {
			errs = append(errs, fmt.Sprintf("timedatectl set-ntp true: %v", err))
		}
	}
	if _, err := exec.LookPath("chronyc"); err == nil {
		if err := run("chronyc", "-a", "makestep"); err != nil {
			errs = append(errs, fmt.Sprintf("chronyc makestep: %v", err))
		}
	} else if _, err := exec.LookPath("systemctl"); err == nil {
		if err := run("systemctl", "restart", "systemd-timesyncd"); err != nil {
			errs = append(errs, fmt.Sprintf("restart systemd-timesyncd: %v", err))
		}
	}

	time.Sleep(1 * time.Second)
	info := s.GetServerTimeInfo(true)
	if len(errs) > 0 && info.Status != "synced" {
		return info, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return info, nil
}
